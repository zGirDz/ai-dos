from __future__ import annotations

import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path
from typing import Any, Dict, Optional


class ShieldStateStore:
    """Durable source of truth for global and per-user shield state."""

    VALID_SCOPES = {"GLOBAL", "USER"}
    VALID_LEVELS = {0, 1, 2, 3}

    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.db_path, timeout=5.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA synchronous=FULL")
        # BUG-11 fix: bật foreign key enforcement (consistent với RecoveryEpisodeStore)
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    def _initialize(self) -> None:
        with self._lock, closing(self._connect()) as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS shield_states (
                    scope TEXT NOT NULL,
                    subject_id TEXT NOT NULL,
                    level INTEGER NOT NULL CHECK(level BETWEEN 0 AND 3),
                    status TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    version INTEGER NOT NULL,
                    updated_at REAL NOT NULL,
                    PRIMARY KEY (scope, subject_id)
                );
                CREATE TABLE IF NOT EXISTS shield_metadata (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at REAL NOT NULL
                );
                """
            )
            connection.commit()

    @classmethod
    def _normalize_identity(
        cls, scope: str, subject_id: Optional[str]
    ) -> tuple[str, str]:
        normalized_scope = str(scope or "").strip().upper()
        if normalized_scope not in cls.VALID_SCOPES:
            raise ValueError(f"Invalid shield scope: {scope}")
        if normalized_scope == "GLOBAL":
            return normalized_scope, "system"
        normalized_subject = str(subject_id or "").strip()
        if not normalized_subject:
            raise ValueError("USER shield requires subject_id")
        return normalized_scope, normalized_subject

    def set_state(
        self,
        scope: str,
        subject_id: Optional[str],
        level: int,
        reason: str,
        risk_score: float = 0.0,
        status: str = "ACTIVE",
    ) -> Dict[str, Any]:
        normalized_scope, normalized_subject = self._normalize_identity(
            scope, subject_id
        )
        normalized_level = int(level)
        if normalized_level not in self.VALID_LEVELS:
            raise ValueError(f"Invalid shield level: {level}")
        normalized_risk = max(0.0, min(float(risk_score), 100.0))
        now = time.time()

        with self._lock, closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """
                SELECT version FROM shield_states
                WHERE scope = ? AND subject_id = ?
                """,
                (normalized_scope, normalized_subject),
            ).fetchone()
            version = int(row["version"]) + 1 if row else 1
            connection.execute(
                """
                INSERT INTO shield_states (
                    scope, subject_id, level, status, reason,
                    risk_score, version, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scope, subject_id) DO UPDATE SET
                    level = excluded.level,
                    status = excluded.status,
                    reason = excluded.reason,
                    risk_score = excluded.risk_score,
                    version = excluded.version,
                    updated_at = excluded.updated_at
                """,
                (
                    normalized_scope,
                    normalized_subject,
                    normalized_level,
                    str(status or "ACTIVE").strip().upper(),
                    str(reason or "UNSPECIFIED"),
                    normalized_risk,
                    version,
                    now,
                ),
            )
            connection.commit()
        return self.get_state(normalized_scope, normalized_subject) or {}

    def get_state(
        self, scope: str, subject_id: Optional[str]
    ) -> Optional[Dict[str, Any]]:
        normalized_scope, normalized_subject = self._normalize_identity(
            scope, subject_id
        )
        with self._lock, closing(self._connect()) as connection:
            row = connection.execute(
                """
                SELECT scope, subject_id, level, status, reason,
                       risk_score, version, updated_at
                FROM shield_states
                WHERE scope = ? AND subject_id = ?
                """,
                (normalized_scope, normalized_subject),
            ).fetchone()
        return dict(row) if row else None

    def get_effective_level(self, user_id: str) -> int:
        """Return max(global, user); missing/corrupt global fails to level 3."""
        try:
            global_state = self.get_state("GLOBAL", "system")
            if global_state is None:
                return 3
            user_state = self.get_state("USER", user_id)
            global_level = int(global_state["level"])
            user_level = int(user_state["level"]) if user_state else 0
            if global_level not in self.VALID_LEVELS:
                return 3
            if user_level not in self.VALID_LEVELS:
                return 3
            return max(global_level, user_level)
        except (OSError, sqlite3.Error, TypeError, ValueError, KeyError):
            return 3

    def set_metadata(self, key: str, value: str) -> None:
        normalized_key = str(key or "").strip()
        if not normalized_key:
            raise ValueError("Metadata key is required")
        with self._lock, closing(self._connect()) as connection:
            connection.execute(
                """
                INSERT INTO shield_metadata(key, value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    value = excluded.value,
                    updated_at = excluded.updated_at
                """,
                (normalized_key, str(value), time.time()),
            )
            connection.commit()

    def get_metadata(self, key: str, default: Optional[str] = None) -> Optional[str]:
        try:
            with self._lock, closing(self._connect()) as connection:
                row = connection.execute(
                    "SELECT value FROM shield_metadata WHERE key = ?",
                    (str(key),),
                ).fetchone()
            return str(row["value"]) if row else default
        except (OSError, sqlite3.Error):
            return default

    def health_check(self) -> bool:
        return bool(self.collect_health_evidence()["healthy"])

    def collect_health_evidence(self) -> Dict[str, Any]:
        probe_key = f"shield_health_probe_{time.time_ns()}"
        try:
            with self._lock, closing(self._connect()) as connection:
                result = connection.execute(
                    "PRAGMA quick_check"
                ).fetchone()
                quick_check_ok = bool(result and result[0] == "ok")
                connection.execute("BEGIN IMMEDIATE")
                connection.execute(
                    """
                    INSERT INTO shield_metadata(key, value, updated_at)
                    VALUES (?, 'HEALTH_PROBE', ?)
                    """,
                    (probe_key, time.time()),
                )
                write_visible = connection.execute(
                    "SELECT 1 FROM shield_metadata WHERE key = ?",
                    (probe_key,),
                ).fetchone() is not None
                connection.rollback()
                rollback_verified = connection.execute(
                    "SELECT 1 FROM shield_metadata WHERE key = ?",
                    (probe_key,),
                ).fetchone() is None
            healthy = bool(
                quick_check_ok and write_visible and rollback_verified
            )
            return {
                "healthy": healthy,
                "check_type": "SQLITE_TRANSACTION_ROLLBACK",
                "quick_check": quick_check_ok,
                "transaction_write": write_visible,
                "rollback_verified": rollback_verified,
            }
        except (OSError, sqlite3.Error) as exc:
            # BUG-05 fix: log nguyên nhân thực thay vì nuốt exception
            print(f"⚠️  [ShieldStateStore] Health probe thất bại: {exc}")
            return {
                "healthy": False,
                "check_type": "SQLITE_TRANSACTION_ROLLBACK",
                "quick_check": False,
                "transaction_write": False,
                "rollback_verified": False,
                "error": str(exc),
            }

    def reset_states(self, reason: str = "MANUAL_RESET") -> None:
        with self._lock, closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                "DELETE FROM shield_states WHERE scope = 'USER'"
            )
            connection.execute(
                """
                INSERT INTO shield_states (
                    scope, subject_id, level, status, reason,
                    risk_score, version, updated_at
                ) VALUES ('GLOBAL', 'system', 0, 'ACTIVE', ?, 0, 1, ?)
                ON CONFLICT(scope, subject_id) DO UPDATE SET
                    level = 0,
                    status = 'ACTIVE',
                    reason = excluded.reason,
                    risk_score = 0,
                    version = shield_states.version + 1,
                    updated_at = excluded.updated_at
                """,
                (str(reason), time.time()),
            )
            connection.commit()
