from __future__ import annotations

import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path
from typing import Any, Dict, Optional


class RecoveryEpisodeStore:
    """Durable, fail-closed recovery evidence state machine."""

    ACTIVE_STATES = (
        "FAILED",
        "COORDINATION_RECOVERED",
        "VALIDATING",
        "READY_FOR_RESTRICTED",
        "AWAITING_OWNER",
    )
    SCHEMA_SQL = """
        CREATE TABLE IF NOT EXISTS recovery_episodes (
            episode_id TEXT PRIMARY KEY,
            status TEXT NOT NULL CHECK(status IN (
                'FAILED', 'COORDINATION_RECOVERED', 'VALIDATING',
                'READY_FOR_RESTRICTED', 'AWAITING_OWNER', 'RECOVERED',
                'SUPERSEDED', 'CANCELLED'
            )),
            trigger_event_id TEXT NOT NULL,
            trigger_reason TEXT NOT NULL,
            healthy_evidence_count INTEGER NOT NULL DEFAULT 0,
            required_evidence_count INTEGER NOT NULL,
            last_health_timestamp REAL,
            restricted_applied INTEGER NOT NULL DEFAULT 0
                CHECK(restricted_applied IN (0, 1)),
            restricted_pending INTEGER NOT NULL DEFAULT 0
                CHECK(restricted_pending IN (0, 1)),
            restricted_applied_at REAL,
            restricted_event_id TEXT,
            integrity_applied INTEGER NOT NULL DEFAULT 0
                CHECK(integrity_applied IN (0, 1)),
            integrity_pending INTEGER NOT NULL DEFAULT 0
                CHECK(integrity_pending IN (0, 1)),
            integrity_applied_at REAL,
            integrity_event_id TEXT,
            owner_confirmation_pending INTEGER NOT NULL DEFAULT 0
                CHECK(owner_confirmation_pending IN (0, 1)),
            owner_confirmed INTEGER NOT NULL DEFAULT 0
                CHECK(owner_confirmed IN (0, 1)),
            owner_confirmation_event_id TEXT,
            owner_confirmed_at REAL,
            owner_reason_sha256 TEXT,
            owner_reason_length INTEGER,
            started_at REAL NOT NULL,
            updated_at REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS recovery_health_evidence (
            event_id TEXT PRIMARY KEY,
            episode_id TEXT NOT NULL,
            checked_at REAL NOT NULL,
            healthy INTEGER NOT NULL CHECK(healthy IN (0, 1)),
            recorded_at REAL NOT NULL,
            FOREIGN KEY (episode_id)
                REFERENCES recovery_episodes(episode_id)
        );
        CREATE TABLE IF NOT EXISTS recovery_episode_transitions (
            event_id TEXT PRIMARY KEY,
            episode_id TEXT NOT NULL,
            transition_type TEXT NOT NULL,
            recorded_at REAL NOT NULL,
            FOREIGN KEY (episode_id)
                REFERENCES recovery_episodes(episode_id)
        );
        CREATE INDEX IF NOT EXISTS idx_recovery_episode_status
            ON recovery_episodes(status, updated_at);
        CREATE INDEX IF NOT EXISTS idx_recovery_evidence_episode
            ON recovery_health_evidence(episode_id, checked_at);
        CREATE INDEX IF NOT EXISTS idx_recovery_transition_episode
            ON recovery_episode_transitions(episode_id, recorded_at);
    """

    def __init__(
        self,
        db_path: str | Path,
        required_healthy_evidence: int = 4,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.required_healthy_evidence = max(
            int(required_healthy_evidence), 2
        )
        self._lock = threading.RLock()
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.db_path, timeout=5.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA synchronous=FULL")
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    def _initialize(self) -> None:
        with self._lock, closing(self._connect()) as connection:
            schema_row = connection.execute(
                """
                SELECT sql FROM sqlite_master
                WHERE type = 'table' AND name = 'recovery_episodes'
                """
            ).fetchone()
            schema_sql = str(schema_row["sql"] or "") if schema_row else ""
            if schema_row and "COORDINATION_RECOVERED" not in schema_sql:
                self._migrate_legacy_schema(connection)
            connection.executescript(self.SCHEMA_SQL)
            columns = {
                str(row["name"])
                for row in connection.execute(
                    "PRAGMA table_info(recovery_episodes)"
                ).fetchall()
            }
            if "restricted_applied" not in columns:
                connection.execute(
                    "ALTER TABLE recovery_episodes ADD COLUMN "
                    "restricted_applied INTEGER NOT NULL DEFAULT 0 "
                    "CHECK(restricted_applied IN (0, 1))"
                )
            if "restricted_applied_at" not in columns:
                connection.execute(
                    "ALTER TABLE recovery_episodes ADD COLUMN "
                    "restricted_applied_at REAL"
                )
            if "restricted_pending" not in columns:
                connection.execute(
                    "ALTER TABLE recovery_episodes ADD COLUMN "
                    "restricted_pending INTEGER NOT NULL DEFAULT 0 "
                    "CHECK(restricted_pending IN (0, 1))"
                )
            if "restricted_event_id" not in columns:
                connection.execute(
                    "ALTER TABLE recovery_episodes ADD COLUMN "
                    "restricted_event_id TEXT"
                )
            if "integrity_applied" not in columns:
                connection.execute(
                    "ALTER TABLE recovery_episodes ADD COLUMN "
                    "integrity_applied INTEGER NOT NULL DEFAULT 0 "
                    "CHECK(integrity_applied IN (0, 1))"
                )
            if "integrity_pending" not in columns:
                connection.execute(
                    "ALTER TABLE recovery_episodes ADD COLUMN "
                    "integrity_pending INTEGER NOT NULL DEFAULT 0 "
                    "CHECK(integrity_pending IN (0, 1))"
                )
            if "integrity_applied_at" not in columns:
                connection.execute(
                    "ALTER TABLE recovery_episodes ADD COLUMN "
                    "integrity_applied_at REAL"
                )
            if "integrity_event_id" not in columns:
                connection.execute(
                    "ALTER TABLE recovery_episodes ADD COLUMN "
                    "integrity_event_id TEXT"
                )
            owner_columns = {
                "owner_confirmation_pending": (
                    "INTEGER NOT NULL DEFAULT 0 CHECK("
                    "owner_confirmation_pending IN (0, 1))"
                ),
                "owner_confirmed": (
                    "INTEGER NOT NULL DEFAULT 0 CHECK(owner_confirmed IN (0, 1))"
                ),
                "owner_confirmation_event_id": "TEXT",
                "owner_confirmed_at": "REAL",
                "owner_reason_sha256": "TEXT",
                "owner_reason_length": "INTEGER",
            }
            for column_name, declaration in owner_columns.items():
                if column_name not in columns:
                    connection.execute(
                        f"ALTER TABLE recovery_episodes ADD COLUMN "
                        f"{column_name} {declaration}"
                    )
            connection.execute(
                """
                UPDATE recovery_episodes
                SET required_evidence_count = ?,
                    status = CASE
                        WHEN status = 'READY_FOR_RESTRICTED'
                         AND healthy_evidence_count < ?
                        THEN 'VALIDATING'
                        ELSE status
                    END
                WHERE status IN (
                    'FAILED', 'COORDINATION_RECOVERED', 'VALIDATING',
                    'READY_FOR_RESTRICTED', 'AWAITING_OWNER'
                ) AND required_evidence_count < ?
                """,
                (
                    self.required_healthy_evidence,
                    self.required_healthy_evidence,
                    self.required_healthy_evidence,
                ),
            )
            violations = connection.execute(
                "PRAGMA foreign_key_check"
            ).fetchall()
            if violations:
                raise RuntimeError(
                    "Recovery database contains invalid relationships."
                )
            connection.commit()

    def _migrate_legacy_schema(self, connection: sqlite3.Connection) -> None:
        connection.executescript(
            f"""
            PRAGMA foreign_keys=OFF;
            BEGIN IMMEDIATE;
            ALTER TABLE recovery_health_evidence
                RENAME TO recovery_health_evidence_legacy;
            ALTER TABLE recovery_episodes
                RENAME TO recovery_episodes_legacy;
            {self.SCHEMA_SQL}
            INSERT INTO recovery_episodes (
                episode_id, status, trigger_event_id, trigger_reason,
                healthy_evidence_count, required_evidence_count,
                last_health_timestamp, started_at, updated_at
            )
            SELECT
                episode_id,
                CASE status
                    WHEN 'LOCKED' THEN 'FAILED'
                    WHEN 'COMPLETED' THEN 'RECOVERED'
                    ELSE status
                END,
                trigger_event_id, trigger_reason,
                healthy_evidence_count, required_evidence_count,
                last_health_timestamp, started_at, updated_at
            FROM recovery_episodes_legacy;
            INSERT INTO recovery_health_evidence (
                event_id, episode_id, checked_at, healthy, recorded_at
            )
            SELECT event_id, episode_id, checked_at, healthy, recorded_at
            FROM recovery_health_evidence_legacy;
            DROP TABLE recovery_health_evidence_legacy;
            DROP TABLE recovery_episodes_legacy;
            COMMIT;
            PRAGMA foreign_keys=ON;
            """
        )

    @staticmethod
    def _episode_id() -> str:
        return f"recovery_episode_{time.time_ns()}"

    @classmethod
    def _active_placeholders(cls) -> str:
        return ", ".join("?" for _ in cls.ACTIVE_STATES)

    def start_episode(
        self,
        trigger_event_id: str,
        trigger_reason: str,
    ) -> Dict[str, Any]:
        normalized_event_id = str(trigger_event_id or "").strip()
        normalized_reason = str(trigger_reason or "").strip()
        if not normalized_event_id or not normalized_reason:
            raise ValueError("Recovery trigger identity and reason are required")
        now = time.time()
        episode_id = self._episode_id()
        placeholders = self._active_placeholders()
        with self._lock, closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                """
                SELECT * FROM recovery_episodes
                WHERE trigger_event_id = ?
                ORDER BY started_at DESC LIMIT 1
                """,
                (normalized_event_id,),
            ).fetchone()
            if existing is not None:
                connection.commit()
                return dict(existing)
            connection.execute(
                f"""
                UPDATE recovery_episodes
                SET status = 'SUPERSEDED', updated_at = ?
                WHERE status IN ({placeholders})
                """,
                (now, *self.ACTIVE_STATES),
            )
            connection.execute(
                """
                INSERT INTO recovery_episodes (
                    episode_id, status, trigger_event_id, trigger_reason,
                    healthy_evidence_count, required_evidence_count,
                    last_health_timestamp, started_at, updated_at
                ) VALUES (?, 'FAILED', ?, ?, 0, ?, NULL, ?, ?)
                """,
                (
                    episode_id,
                    normalized_event_id,
                    normalized_reason,
                    self.required_healthy_evidence,
                    now,
                    now,
                ),
            )
            connection.commit()
        return self.get_episode(episode_id) or {}

    def get_episode(self, episode_id: str) -> Optional[Dict[str, Any]]:
        with self._lock, closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT * FROM recovery_episodes WHERE episode_id = ?",
                (str(episode_id),),
            ).fetchone()
        return dict(row) if row else None

    def get_active_episode(self) -> Optional[Dict[str, Any]]:
        placeholders = self._active_placeholders()
        with self._lock, closing(self._connect()) as connection:
            row = connection.execute(
                f"""
                SELECT * FROM recovery_episodes
                WHERE status IN ({placeholders})
                ORDER BY started_at DESC LIMIT 1
                """,
                self.ACTIVE_STATES,
            ).fetchone()
        return dict(row) if row else None

    def mark_coordination_recovered(
        self, event_id: str
    ) -> Optional[Dict[str, Any]]:
        normalized_event_id = str(event_id or "").strip()
        if not normalized_event_id:
            raise ValueError("Recovery transition event ID is required")
        placeholders = self._active_placeholders()
        with self._lock, closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            episode = connection.execute(
                f"""
                SELECT * FROM recovery_episodes
                WHERE status IN ({placeholders})
                ORDER BY started_at DESC LIMIT 1
                """,
                self.ACTIVE_STATES,
            ).fetchone()
            if episode is None:
                connection.commit()
                return None
            try:
                connection.execute(
                    """
                    INSERT INTO recovery_episode_transitions (
                        event_id, episode_id, transition_type, recorded_at
                    ) VALUES (?, ?, 'COORDINATION_RECOVERED', ?)
                    """,
                    (
                        normalized_event_id,
                        episode["episode_id"],
                        time.time(),
                    ),
                )
            except sqlite3.IntegrityError:
                result = dict(episode)
                result.update(
                    {"accepted": False, "reason": "DUPLICATE_TRANSITION"}
                )
                # BUG-03 fix: rollback thay vì commit — BEGIN IMMEDIATE đã mở
                # transaction; commit() sẽ đẩy bất kỳ operation ngoài ý muốn nào.
                connection.rollback()
                return result
            if episode["status"] != "FAILED":
                result = dict(episode)
                result.update(
                    {"accepted": False, "reason": "INVALID_TRANSITION"}
                )
                connection.rollback()
                return result
            connection.execute(
                """
                UPDATE recovery_episodes
                SET status = 'COORDINATION_RECOVERED', updated_at = ?
                WHERE episode_id = ?
                """,
                (time.time(), episode["episode_id"]),
            )
            connection.commit()
        result = self.get_episode(str(episode["episode_id"])) or {}
        result.update({"accepted": True, "reason": "TRANSITION_RECORDED"})
        return result

    def record_health_observation(
        self,
        event_id: str,
        checked_at: float,
        healthy: bool,
    ) -> Optional[Dict[str, Any]]:
        normalized_event_id = str(event_id or "").strip()
        if not normalized_event_id or not isinstance(healthy, bool):
            raise ValueError("Valid recovery health evidence is required")
        normalized_checked_at = float(checked_at)
        placeholders = self._active_placeholders()
        with self._lock, closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            episode = connection.execute(
                f"""
                SELECT * FROM recovery_episodes
                WHERE status IN ({placeholders})
                ORDER BY started_at DESC LIMIT 1
                """,
                self.ACTIVE_STATES,
            ).fetchone()
            if episode is None:
                connection.commit()
                return None
            if episode["status"] == "FAILED":
                result = dict(episode)
                result.update(
                    {
                        "accepted": False,
                        "reason": "COORDINATION_NOT_RECOVERED",
                    }
                )
                connection.commit()
                return result
            last_timestamp = episode["last_health_timestamp"]
            if (
                last_timestamp is not None
                and normalized_checked_at <= float(last_timestamp)
            ):
                result = dict(episode)
                result.update(
                    {"accepted": False, "reason": "NON_MONOTONIC_EVIDENCE"}
                )
                connection.commit()
                return result
            try:
                connection.execute(
                    """
                    INSERT INTO recovery_health_evidence (
                        event_id, episode_id, checked_at, healthy, recorded_at
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        normalized_event_id,
                        episode["episode_id"],
                        normalized_checked_at,
                        int(healthy),
                        time.time(),
                    ),
                )
            except sqlite3.IntegrityError:
                result = dict(episode)
                result.update(
                    {"accepted": False, "reason": "DUPLICATE_EVIDENCE"}
                )
                connection.commit()
                return result

            evidence_count = (
                min(
                    int(episode["healthy_evidence_count"]) + 1,
                    int(episode["required_evidence_count"]),
                )
                if healthy
                else 0
            )
            if not healthy:
                if str(episode["status"]) in {"AWAITING_OWNER", "READY_FOR_RESTRICTED"}:
                    # BUG-09: log rõ để operator biết phải tích lũy lại từ đầu
                    print(
                        f"⚠️  [RECOVERY] Health regression từ [{episode['status']}]. "
                        f"Tất cả tiến độ restricted/integrity bị hủy. "
                        f"Hệ thống cần tích lũy lại "
                        f"{self.required_healthy_evidence} health reports từ đầu."
                    )
                status = "COORDINATION_RECOVERED"
            elif str(episode["status"]) == "AWAITING_OWNER":
                status = "AWAITING_OWNER"
            elif evidence_count >= int(episode["required_evidence_count"]):
                status = "READY_FOR_RESTRICTED"
            else:
                status = "VALIDATING"
            now = time.time()
            restricted_revoked = bool(
                not healthy
                and (
                    int(episode["restricted_applied"] or 0) == 1
                    or int(episode["restricted_pending"] or 0) == 1
                )
            )
            connection.execute(
                """
                UPDATE recovery_episodes
                SET status = ?, healthy_evidence_count = ?,
                    last_health_timestamp = ?, updated_at = ?,
                    restricted_applied = CASE
                        WHEN ? = 1 THEN 0 ELSE restricted_applied END,
                    restricted_pending = CASE
                        WHEN ? = 1 THEN 0 ELSE restricted_pending END,
                    restricted_applied_at = CASE
                        WHEN ? = 1 THEN NULL ELSE restricted_applied_at END,
                    restricted_event_id = CASE
                        WHEN ? = 1 THEN NULL ELSE restricted_event_id END,
                    integrity_applied = CASE
                        WHEN ? = 1 THEN 0 ELSE integrity_applied END,
                    integrity_pending = CASE
                        WHEN ? = 1 THEN 0 ELSE integrity_pending END,
                    integrity_applied_at = CASE
                        WHEN ? = 1 THEN NULL ELSE integrity_applied_at END,
                    integrity_event_id = CASE
                        WHEN ? = 1 THEN NULL ELSE integrity_event_id END,
                    owner_confirmation_pending = CASE
                        WHEN ? = 1 THEN 0 ELSE owner_confirmation_pending END,
                    owner_confirmation_event_id = CASE
                        WHEN ? = 1 THEN NULL ELSE owner_confirmation_event_id END,
                    owner_reason_sha256 = CASE
                        WHEN ? = 1 THEN NULL ELSE owner_reason_sha256 END,
                    owner_reason_length = CASE
                        WHEN ? = 1 THEN NULL ELSE owner_reason_length END
                WHERE episode_id = ?
                """,
                (
                    status,
                    evidence_count,
                    normalized_checked_at,
                    now,
                    int(not healthy),
                    int(not healthy),
                    int(not healthy),
                    int(not healthy),
                    int(not healthy),
                    int(not healthy),
                    int(not healthy),
                    int(not healthy),
                    int(not healthy),
                    int(not healthy),
                    int(not healthy),
                    int(not healthy),
                    episode["episode_id"],
                ),
            )
            connection.commit()
        result = self.get_episode(str(episode["episode_id"])) or {}
        result.update(
            {
                "accepted": True,
                "reason": "EVIDENCE_RECORDED",
                "restricted_revoked": restricted_revoked,
            }
        )
        return result

    def prepare_restricted_transition(
        self,
        episode_id: str,
        event_id: str,
    ) -> Dict[str, Any]:
        normalized_episode_id = str(episode_id or "").strip()
        normalized_event_id = str(event_id or "").strip()
        if not normalized_episode_id or not normalized_event_id:
            raise ValueError("Restricted transition identity is required")
        with self._lock, closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            episode = connection.execute(
                "SELECT * FROM recovery_episodes WHERE episode_id = ?",
                (normalized_episode_id,),
            ).fetchone()
            if episode is None:
                connection.rollback()
                return {"accepted": False, "reason": "EPISODE_NOT_FOUND"}
            if int(episode["restricted_applied"] or 0) == 1:
                result = dict(episode)
                result.update(
                    {"accepted": False, "reason": "ALREADY_APPLIED"}
                )
                connection.commit()
                return result
            if str(episode["status"]) != "READY_FOR_RESTRICTED":
                result = dict(episode)
                result.update(
                    {"accepted": False, "reason": "INVALID_TRANSITION"}
                )
                connection.rollback()
                return result
            existing_event_id = str(
                episode["restricted_event_id"] or ""
            ).strip()
            if int(episode["restricted_pending"] or 0) == 1:
                result = dict(episode)
                result.update(
                    {
                        "accepted": existing_event_id == normalized_event_id,
                        "reason": (
                            "PENDING_RETRY"
                            if existing_event_id == normalized_event_id
                            else "PENDING_EVENT_MISMATCH"
                        ),
                    }
                )
                if result["accepted"]:
                    connection.commit()
                else:
                    connection.rollback()
                return result
            connection.execute(
                """
                UPDATE recovery_episodes
                SET restricted_pending = 1,
                    restricted_event_id = ?, updated_at = ?
                WHERE episode_id = ?
                """,
                (normalized_event_id, time.time(), normalized_episode_id),
            )
            connection.commit()
        result = self.get_episode(normalized_episode_id) or {}
        result.update({"accepted": True, "reason": "PENDING_RECORDED"})
        return result

    def mark_restricted_applied(
        self,
        episode_id: str,
        event_id: str,
    ) -> Dict[str, Any]:
        normalized_episode_id = str(episode_id or "").strip()
        normalized_event_id = str(event_id or "").strip()
        if not normalized_episode_id or not normalized_event_id:
            raise ValueError("Restricted transition identity is required")
        with self._lock, closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            episode = connection.execute(
                "SELECT * FROM recovery_episodes WHERE episode_id = ?",
                (normalized_episode_id,),
            ).fetchone()
            if episode is None:
                connection.rollback()
                return {"accepted": False, "reason": "EPISODE_NOT_FOUND"}
            if int(episode["restricted_applied"] or 0) == 1:
                result = dict(episode)
                result.update(
                    {"accepted": False, "reason": "ALREADY_APPLIED"}
                )
                connection.commit()
                return result
            if (
                int(episode["restricted_pending"] or 0) != 1
                or str(episode["restricted_event_id"] or "")
                != normalized_event_id
            ):
                result = dict(episode)
                result.update(
                    {"accepted": False, "reason": "TRANSITION_NOT_PREPARED"}
                )
                connection.rollback()
                return result
            if str(episode["status"]) != "READY_FOR_RESTRICTED":
                result = dict(episode)
                result.update(
                    {"accepted": False, "reason": "INVALID_TRANSITION"}
                )
                connection.rollback()
                return result
            now = time.time()
            try:
                connection.execute(
                    """
                    INSERT INTO recovery_episode_transitions (
                        event_id, episode_id, transition_type, recorded_at
                    ) VALUES (?, ?, 'RESTRICTED_APPLIED', ?)
                    """,
                    (normalized_event_id, normalized_episode_id, now),
                )
            except sqlite3.IntegrityError:
                connection.rollback()
                result = dict(episode)
                result.update(
                    {"accepted": False, "reason": "DUPLICATE_TRANSITION"}
                )
                return result
            connection.execute(
                """
                UPDATE recovery_episodes
                SET restricted_applied = 1,
                    restricted_pending = 0,
                    restricted_applied_at = ?,
                    restricted_event_id = ?,
                    updated_at = ?
                WHERE episode_id = ?
                """,
                (
                    now,
                    normalized_event_id,
                    now,
                    normalized_episode_id,
                ),
            )
            connection.commit()
        result = self.get_episode(normalized_episode_id) or {}
        result.update({"accepted": True, "reason": "TRANSITION_RECORDED"})
        return result

    def prepare_integrity_transition(
        self, episode_id: str, event_id: str
    ) -> Dict[str, Any]:
        normalized_episode_id = str(episode_id or "").strip()
        normalized_event_id = str(event_id or "").strip()
        if not normalized_episode_id or not normalized_event_id:
            raise ValueError("Integrity transition identity is required")
        with self._lock, closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            episode = connection.execute(
                "SELECT * FROM recovery_episodes WHERE episode_id = ?",
                (normalized_episode_id,),
            ).fetchone()
            if episode is None:
                connection.rollback()
                return {"accepted": False, "reason": "EPISODE_NOT_FOUND"}
            if int(episode["integrity_applied"] or 0) == 1:
                result = dict(episode)
                result.update(
                    {"accepted": False, "reason": "ALREADY_APPLIED"}
                )
                connection.commit()
                return result
            if (
                str(episode["status"]) != "READY_FOR_RESTRICTED"
                or int(episode["restricted_applied"] or 0) != 1
            ):
                result = dict(episode)
                result.update(
                    {"accepted": False, "reason": "INVALID_TRANSITION"}
                )
                connection.rollback()
                return result
            existing_event_id = str(
                episode["integrity_event_id"] or ""
            ).strip()
            if int(episode["integrity_pending"] or 0) == 1:
                result = dict(episode)
                result.update(
                    {
                        "accepted": existing_event_id == normalized_event_id,
                        "reason": (
                            "PENDING_RETRY"
                            if existing_event_id == normalized_event_id
                            else "PENDING_EVENT_MISMATCH"
                        ),
                    }
                )
                if result["accepted"]:
                    connection.commit()
                else:
                    connection.rollback()
                return result
            connection.execute(
                """
                UPDATE recovery_episodes
                SET integrity_pending = 1,
                    integrity_event_id = ?, updated_at = ?
                WHERE episode_id = ?
                """,
                (normalized_event_id, time.time(), normalized_episode_id),
            )
            connection.commit()
        result = self.get_episode(normalized_episode_id) or {}
        result.update({"accepted": True, "reason": "PENDING_RECORDED"})
        return result

    def mark_integrity_applied(
        self, episode_id: str, event_id: str
    ) -> Dict[str, Any]:
        normalized_episode_id = str(episode_id or "").strip()
        normalized_event_id = str(event_id or "").strip()
        if not normalized_episode_id or not normalized_event_id:
            raise ValueError("Integrity transition identity is required")
        with self._lock, closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            episode = connection.execute(
                "SELECT * FROM recovery_episodes WHERE episode_id = ?",
                (normalized_episode_id,),
            ).fetchone()
            if episode is None:
                connection.rollback()
                return {"accepted": False, "reason": "EPISODE_NOT_FOUND"}
            if int(episode["integrity_applied"] or 0) == 1:
                result = dict(episode)
                result.update(
                    {"accepted": False, "reason": "ALREADY_APPLIED"}
                )
                connection.commit()
                return result
            if (
                int(episode["integrity_pending"] or 0) != 1
                or str(episode["integrity_event_id"] or "")
                != normalized_event_id
                or str(episode["status"]) != "READY_FOR_RESTRICTED"
                or int(episode["restricted_applied"] or 0) != 1
            ):
                result = dict(episode)
                result.update(
                    {"accepted": False, "reason": "TRANSITION_NOT_PREPARED"}
                )
                connection.rollback()
                return result
            now = time.time()
            try:
                connection.execute(
                    """
                    INSERT INTO recovery_episode_transitions (
                        event_id, episode_id, transition_type, recorded_at
                    ) VALUES (?, ?, 'INTEGRITY_APPLIED', ?)
                    """,
                    (normalized_event_id, normalized_episode_id, now),
                )
            except sqlite3.IntegrityError:
                connection.rollback()
                result = dict(episode)
                result.update(
                    {"accepted": False, "reason": "DUPLICATE_TRANSITION"}
                )
                return result
            connection.execute(
                """
                UPDATE recovery_episodes
                SET status = 'AWAITING_OWNER',
                    integrity_applied = 1,
                    integrity_pending = 0,
                    integrity_applied_at = ?,
                    integrity_event_id = ?,
                    updated_at = ?
                WHERE episode_id = ?
                """,
                (
                    now,
                    normalized_event_id,
                    now,
                    normalized_episode_id,
                ),
            )
            connection.commit()
        result = self.get_episode(normalized_episode_id) or {}
        result.update({"accepted": True, "reason": "TRANSITION_RECORDED"})
        return result

    def prepare_owner_confirmation(
        self,
        episode_id: str,
        event_id: str,
        reason_sha256: str,
        reason_length: int,
    ) -> Dict[str, Any]:
        normalized_episode_id = str(episode_id or "").strip()
        normalized_event_id = str(event_id or "").strip()
        normalized_hash = str(reason_sha256 or "").strip().lower()
        normalized_length = int(reason_length)
        if (
            not normalized_episode_id
            or not normalized_event_id
            or len(normalized_hash) != 64
            or any(ch not in "0123456789abcdef" for ch in normalized_hash)
            or normalized_length <= 0
        ):
            raise ValueError("Valid owner confirmation evidence is required")
        with self._lock, closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            episode = connection.execute(
                "SELECT * FROM recovery_episodes WHERE episode_id = ?",
                (normalized_episode_id,),
            ).fetchone()
            if episode is None:
                connection.rollback()
                return {"accepted": False, "reason": "EPISODE_NOT_FOUND"}
            if int(episode["owner_confirmed"] or 0) == 1:
                result = dict(episode)
                result.update(
                    {"accepted": False, "reason": "ALREADY_CONFIRMED"}
                )
                connection.commit()
                return result
            if (
                str(episode["status"]) != "AWAITING_OWNER"
                or int(episode["restricted_applied"] or 0) != 1
                or int(episode["integrity_applied"] or 0) != 1
            ):
                result = dict(episode)
                result.update(
                    {"accepted": False, "reason": "INVALID_TRANSITION"}
                )
                connection.rollback()
                return result
            existing_event_id = str(
                episode["owner_confirmation_event_id"] or ""
            ).strip()
            if int(episode["owner_confirmation_pending"] or 0) == 1:
                matches = bool(
                    existing_event_id == normalized_event_id
                    and str(episode["owner_reason_sha256"] or "")
                    == normalized_hash
                    and int(episode["owner_reason_length"] or 0)
                    == normalized_length
                )
                result = dict(episode)
                result.update(
                    {
                        "accepted": matches,
                        "reason": (
                            "PENDING_RETRY"
                            if matches
                            else "PENDING_EVIDENCE_MISMATCH"
                        ),
                    }
                )
                if matches:
                    connection.commit()
                else:
                    connection.rollback()
                return result
            connection.execute(
                """
                UPDATE recovery_episodes
                SET owner_confirmation_pending = 1,
                    owner_confirmation_event_id = ?,
                    owner_reason_sha256 = ?,
                    owner_reason_length = ?, updated_at = ?
                WHERE episode_id = ?
                """,
                (
                    normalized_event_id,
                    normalized_hash,
                    normalized_length,
                    time.time(),
                    normalized_episode_id,
                ),
            )
            connection.commit()
        result = self.get_episode(normalized_episode_id) or {}
        result.update({"accepted": True, "reason": "PENDING_RECORDED"})
        return result

    def mark_owner_confirmed(
        self, episode_id: str, event_id: str
    ) -> Dict[str, Any]:
        normalized_episode_id = str(episode_id or "").strip()
        normalized_event_id = str(event_id or "").strip()
        with self._lock, closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            episode = connection.execute(
                "SELECT * FROM recovery_episodes WHERE episode_id = ?",
                (normalized_episode_id,),
            ).fetchone()
            if episode is None:
                connection.rollback()
                return {"accepted": False, "reason": "EPISODE_NOT_FOUND"}
            if (
                str(episode["status"]) != "AWAITING_OWNER"
                or int(episode["owner_confirmation_pending"] or 0) != 1
                or str(episode["owner_confirmation_event_id"] or "")
                != normalized_event_id
                or int(episode["integrity_applied"] or 0) != 1
            ):
                result = dict(episode)
                result.update(
                    {"accepted": False, "reason": "TRANSITION_NOT_PREPARED"}
                )
                connection.rollback()
                return result
            now = time.time()
            try:
                connection.execute(
                    """
                    INSERT INTO recovery_episode_transitions (
                        event_id, episode_id, transition_type, recorded_at
                    ) VALUES (?, ?, 'OWNER_CONFIRMED', ?)
                    """,
                    (normalized_event_id, normalized_episode_id, now),
                )
            except sqlite3.IntegrityError:
                connection.rollback()
                result = dict(episode)
                result.update(
                    {"accepted": False, "reason": "DUPLICATE_TRANSITION"}
                )
                return result
            connection.execute(
                """
                UPDATE recovery_episodes
                SET status = 'RECOVERED',
                    owner_confirmation_pending = 0,
                    owner_confirmed = 1,
                    owner_confirmed_at = ?, updated_at = ?
                WHERE episode_id = ?
                """,
                (now, now, normalized_episode_id),
            )
            connection.commit()
        result = self.get_episode(normalized_episode_id) or {}
        result.update({"accepted": True, "reason": "TRANSITION_RECORDED"})
        return result

    def health_check(self) -> bool:
        try:
            with self._lock, closing(self._connect()) as connection:
                quick_check = connection.execute(
                    "PRAGMA quick_check"
                ).fetchone()
                violations = connection.execute(
                    "PRAGMA foreign_key_check"
                ).fetchall()
            return bool(
                quick_check
                and str(quick_check[0]).lower() == "ok"
                and not violations
            )
        except (OSError, sqlite3.Error, TypeError, ValueError):
            return False
