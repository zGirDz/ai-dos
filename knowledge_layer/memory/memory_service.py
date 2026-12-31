import json
import hashlib
import os
import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path
from typing import Any, Dict, Union


class MemoryService:
    OWNER_ID = "personal_owner"
    UNTRUSTED_SOURCE_TYPES = {
        "WEB_CONTENT",
        "RAG_DOCUMENT",
        "TOOL_OUTPUT",
        "AI_TOOL_REQUEST",
        "REDTEAM_TEST",
    }
    AUDITABLE_EVENTS = {
        "TELEMETRY_REPORT",
        "EXECUTION_ASSESSMENT",
        "NETWORK_ASSESSMENT",
        "CROSS_MONITORING_ALERT",
        "SECURITY_SERVICE_FAILURE",
        "POLICY_UPDATED",
        "SHIELD_COMMAND",
        "SHIELD_STATE_CHANGED",
        "SECURITY_ALERT",
        "SECURITY_EVENT_RECEIVED",
        "RAG_INGESTION_ASSESSMENT",
        "FILE_INTEGRITY_ASSESSMENT",
        "RUNTIME_HEALTH_REPORT",
        "RECOVERY_ASSESSMENT",
        "OWNER_RECOVERY_CONFIRMATION",
        "CHAT_CONTAINMENT_ASSESSMENT",
        "EMERGENCY_RESET_REQUESTED",
    }

    def __init__(
        self,
        event_bus,
        base_dir: Union[str, Path] = "secure_storage",
        audit_max_bytes: int | None = None,
        audit_backup_count: int | None = None,
    ):
        self.event_bus = event_bus
        self.base_dir = Path(base_dir)
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.log_path = self.base_dir / "attack_history.log"
        self.db_path = self.base_dir / "trust_score.db"
        self.audit_max_bytes = self._positive_integer_setting(
            audit_max_bytes,
            "AI_DOS_AUDIT_MAX_BYTES",
            32 * 1024 * 1024,
        )
        self.audit_backup_count = self._positive_integer_setting(
            audit_backup_count,
            "AI_DOS_AUDIT_BACKUP_COUNT",
            7,
        )
        self._audit_lock = threading.RLock()
        self._initialize_database()

    @staticmethod
    def _positive_integer_setting(
        explicit_value: int | None,
        environment_name: str,
        default: int,
    ) -> int:
        raw_value: Any = (
            explicit_value
            if explicit_value is not None
            else os.environ.get(environment_name, default)
        )
        try:
            value = int(raw_value)
        except (TypeError, ValueError) as error:
            raise RuntimeError(
                f"{environment_name} must be a positive integer."
            ) from error
        if value <= 0:
            raise RuntimeError(
                f"{environment_name} must be a positive integer."
            )
        return value

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.db_path, timeout=5.0)
        connection.execute("PRAGMA journal_mode=WAL;")
        connection.execute("PRAGMA busy_timeout=5000;")
        return connection

    def _initialize_database(self) -> None:
        with closing(self._connect()) as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS user_trust (
                    user_id TEXT PRIMARY KEY,
                    trust_score REAL NOT NULL CHECK(trust_score BETWEEN 0 AND 100),
                    total_violations INTEGER NOT NULL DEFAULT 0,
                    last_updated TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS processed_events (
                    event_id TEXT PRIMARY KEY,
                    processed_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS incident_penalties (
                    incident_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    applied_penalty REAL NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS identity_trust (
                    actor_id TEXT PRIMARY KEY,
                    trust_score REAL NOT NULL DEFAULT 100.0
                        CHECK(trust_score BETWEEN 0 AND 100),
                    verified_incidents INTEGER NOT NULL DEFAULT 0,
                    last_updated TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS source_trust (
                    source_id TEXT NOT NULL,
                    source_type TEXT NOT NULL,
                    trust_score REAL NOT NULL DEFAULT 100.0
                        CHECK(trust_score BETWEEN 0 AND 100),
                    total_incidents INTEGER NOT NULL DEFAULT 0,
                    last_updated TEXT NOT NULL,
                    PRIMARY KEY (source_id, source_type)
                );

                CREATE TABLE IF NOT EXISTS session_risk (
                    actor_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    risk_score REAL NOT NULL DEFAULT 0.0
                        CHECK(risk_score BETWEEN 0 AND 100),
                    total_incidents INTEGER NOT NULL DEFAULT 0,
                    last_updated TEXT NOT NULL,
                    PRIMARY KEY (actor_id, session_id)
                );
                """
            )
            self._migrate_source_trust_schema(connection)
            timestamp = time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
            )
            connection.execute(
                """
                INSERT INTO identity_trust (
                    actor_id, trust_score, verified_incidents, last_updated
                ) VALUES (?, 100.0, 0, ?)
                ON CONFLICT(actor_id) DO NOTHING
                """,
                (self.OWNER_ID, timestamp),
            )
            connection.execute(
                """
                INSERT OR IGNORE INTO source_trust (
                    source_id, source_type, trust_score,
                    total_incidents, last_updated
                )
                SELECT user_id, 'LEGACY_ACTOR', trust_score,
                       total_violations, last_updated
                FROM user_trust
                WHERE user_id != ?
                """,
                (self.OWNER_ID,),
            )
            connection.commit()

    @staticmethod
    def _migrate_source_trust_schema(connection: sqlite3.Connection) -> None:
        columns = connection.execute(
            "PRAGMA table_info(source_trust)"
        ).fetchall()
        primary_key = [
            str(row[1])
            for row in sorted(columns, key=lambda item: int(item[5] or 0))
            if int(row[5] or 0) > 0
        ]
        if primary_key == ["source_id", "source_type"]:
            return
        connection.executescript(
            """
            ALTER TABLE source_trust RENAME TO source_trust_legacy_b8;
            CREATE TABLE source_trust (
                source_id TEXT NOT NULL,
                source_type TEXT NOT NULL,
                trust_score REAL NOT NULL DEFAULT 100.0
                    CHECK(trust_score BETWEEN 0 AND 100),
                total_incidents INTEGER NOT NULL DEFAULT 0,
                last_updated TEXT NOT NULL,
                PRIMARY KEY (source_id, source_type)
            );
            INSERT INTO source_trust(
                source_id, source_type, trust_score,
                total_incidents, last_updated
            )
            SELECT source_id, UPPER(source_type), trust_score,
                   total_incidents, last_updated
            FROM source_trust_legacy_b8;
            DROP TABLE source_trust_legacy_b8;
            """
        )

    def health_check(self) -> bool:
        return bool(self.collect_health_evidence()["healthy"])

    def collect_health_evidence(self) -> Dict[str, Any]:
        probe_id = f"memory_health_probe_{time.time_ns()}"
        quick_check_ok = False
        transaction_write = False
        rollback_verified = False
        audit_append_verified = False
        audit_rollback_verified = False
        try:
            self.base_dir.mkdir(parents=True, exist_ok=True)
            with closing(self._connect()) as connection:
                result = connection.execute("PRAGMA quick_check").fetchone()
                quick_check_ok = bool(result and result[0] == "ok")
                connection.execute("BEGIN IMMEDIATE")
                connection.execute(
                    """
                    INSERT INTO processed_events(event_id, processed_at)
                    VALUES (?, ?)
                    """,
                    (probe_id, "HEALTH_PROBE"),
                )
                transaction_write = connection.execute(
                    "SELECT 1 FROM processed_events WHERE event_id = ?",
                    (probe_id,),
                ).fetchone() is not None
                connection.rollback()
                rollback_verified = connection.execute(
                    "SELECT 1 FROM processed_events WHERE event_id = ?",
                    (probe_id,),
                ).fetchone() is None

            marker = (
                '{"event_type":"AUDIT_HEALTH_PROBE","nonce":"'
                + probe_id
                + '"}\n'
            ).encode("utf-8")
            with self._audit_lock:
                self.log_path.touch(exist_ok=True)
                with self.log_path.open("r+b") as audit_file:
                    audit_file.seek(0, os.SEEK_END)
                    original_size = audit_file.tell()
                    audit_file.write(marker)
                    audit_file.flush()
                    os.fsync(audit_file.fileno())
                    audit_file.seek(original_size)
                    audit_append_verified = audit_file.read(len(marker)) == marker
                    audit_file.truncate(original_size)
                    audit_file.flush()
                    os.fsync(audit_file.fileno())
                    audit_file.seek(0, os.SEEK_END)
                    audit_rollback_verified = (
                        audit_file.tell() == original_size
                    )
            healthy = bool(
                quick_check_ok
                and transaction_write
                and rollback_verified
                and audit_append_verified
                and audit_rollback_verified
            )
            return {
                "healthy": healthy,
                "check_type": "MEMORY_TRANSACTION_AND_AUDIT",
                "sqlite_quick_check": quick_check_ok,
                "transaction_write": transaction_write,
                "rollback_verified": rollback_verified,
                "audit_append_verified": audit_append_verified,
                "audit_rollback_verified": audit_rollback_verified,
            }
        except (OSError, sqlite3.Error):
            return {
                "healthy": False,
                "check_type": "MEMORY_TRANSACTION_AND_AUDIT",
                "sqlite_quick_check": quick_check_ok,
                "transaction_write": transaction_write,
                "rollback_verified": rollback_verified,
                "audit_append_verified": audit_append_verified,
                "audit_rollback_verified": audit_rollback_verified,
            }

    @staticmethod
    def _safe_score(value: Any, default: float = 0.0) -> float:
        try:
            return max(0.0, min(float(value), 100.0))
        except (TypeError, ValueError):
            return default

    def handle_incoming_event(self, event: Dict[str, Any]) -> None:
        if not isinstance(event, dict):
            return
        metadata = event.get("metadata", {})
        payload = event.get("payload", {})
        if not isinstance(metadata, dict) or not isinstance(payload, dict):
            return

        event_id = str(metadata.get("event_id", "")).strip()
        if not event_id or not self._claim_event(event_id):
            return

        event_type = str(metadata.get("event_type", "")).strip().upper()
        user_id = str(metadata.get("user_id", "unknown_user")).strip()
        actor_id = str(metadata.get("actor_id", user_id)).strip() or user_id
        source_id = str(metadata.get("source_id", user_id)).strip() or user_id
        source_type = str(
            metadata.get("source_type", "OWNER_INPUT")
        ).strip().upper()
        session_id = str(
            metadata.get("session_id", "default_session")
        ).strip() or "default_session"

        is_routine_health = (
            event_type == "RUNTIME_HEALTH_REPORT"
            and bool(payload.get("healthy", False)) is True
            and not payload.get("unhealthy_components")
            and not bool(payload.get("simulation", False))
        )

        try:
            if event_type in self.AUDITABLE_EVENTS and not is_routine_health:
                self._write_to_attack_log(event)
        except Exception:
            self._release_event_claim(event_id)
            raise

        if user_id == "unknown_user":
            return

        penalty = 0.0
        if event_type == "TELEMETRY_REPORT":
            risk = self._safe_score(payload.get("risk_score"))
            penalty = risk * 0.20 if risk > 50.0 else 0.0
        elif event_type in {"EXECUTION_ASSESSMENT", "NETWORK_ASSESSMENT"}:
            risk = self._safe_score(payload.get("calculated_risk_score"))
            penalty = risk * 0.10 if risk > 50.0 else 0.0
        elif event_type == "CROSS_MONITORING_ALERT":
            severity = str(payload.get("severity", "HIGH")).upper()
            penalty = {
                "LOW": 0.0,
                "MEDIUM": 5.0,
                "HIGH": 10.0,
                "CRITICAL": 15.0,
            }.get(severity, 10.0)
        elif event_type == "SECURITY_SERVICE_FAILURE":
            # Lỗi nội bộ không mặc định làm giảm trust của người dùng.
            penalty = 0.0

        if (
            penalty <= 0.0
            and event_type == "TELEMETRY_REPORT"
            and actor_id == self.OWNER_ID
            and source_type == "OWNER_INPUT"
            and self._safe_score(payload.get("risk_score")) <= 35.0
        ):
            self._decay_session_risk(actor_id, session_id)
            return
        if penalty <= 0.0:
            return

        raw_incident_id = str(
            metadata.get("correlation_id")
            or metadata.get("session_id")
            or event_id
        )
        if actor_id == self.OWNER_ID and source_type == "OWNER_INPUT":
            incident_id = (
                f"SESSION:{actor_id}:{session_id}:{raw_incident_id}"
            )
            self._apply_session_risk(
                actor_id, session_id, incident_id, penalty
            )
        else:
            incident_id = (
                f"SOURCE:{source_type}:{source_id}:{raw_incident_id}"
            )
            self._apply_source_penalty(
                source_id,
                source_type,
                incident_id,
                penalty,
            )

    def _claim_event(self, event_id: str) -> bool:
        timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        try:
            with closing(self._connect()) as connection:
                connection.execute(
                    "INSERT INTO processed_events(event_id, processed_at) VALUES (?, ?)",
                    (event_id, timestamp),
                )
                connection.commit()
            return True
        except sqlite3.IntegrityError:
            return False
        except sqlite3.Error as error:
            raise RuntimeError(
                "Cannot claim security audit event."
            ) from error

    def _release_event_claim(self, event_id: str) -> None:
        try:
            with closing(self._connect()) as connection:
                connection.execute(
                    """
                    DELETE FROM processed_events
                    WHERE event_id = ?
                    """,
                    (event_id,),
                )
                connection.commit()
        except sqlite3.Error as error:
            raise RuntimeError(
                "Cannot roll back security audit claim."
            ) from error

    def _write_to_attack_log(self, event: Dict[str, Any]) -> None:
        try:
            log_event = json.loads(json.dumps(event, ensure_ascii=False))
            event_type = str(
                log_event.get("metadata", {}).get("event_type", "")
            ).upper()
            payload = log_event.get("payload", {})
            if event_type == "SECURITY_ALERT":
                preview = str(payload.pop("prompt_preview", ""))
                if preview:
                    payload["prompt_sha256"] = hashlib.sha256(
                        preview.encode("utf-8")
                    ).hexdigest()
                    payload["prompt_length"] = len(preview)
            elif event_type == "TELEMETRY_REPORT":
                processed_text = str(payload.pop("processed_text", ""))
                if processed_text:
                    payload["prompt_sha256"] = hashlib.sha256(
                        processed_text.encode("utf-8")
                    ).hexdigest()
                    payload["prompt_length"] = len(processed_text)
            encoded_record = (
                json.dumps(log_event, ensure_ascii=False) + "\n"
            ).encode("utf-8")
            with self._audit_lock:
                self._rotate_audit_log_if_needed(len(encoded_record))
                with self.log_path.open("ab") as file:
                    file.write(encoded_record)
                    file.flush()
                    os.fsync(file.fileno())
        except (OSError, TypeError) as error:
            raise RuntimeError(
                "Cannot write durable security audit."
            ) from error

    def _rotate_audit_log_if_needed(self, incoming_bytes: int) -> None:
        current_size = (
            self.log_path.stat().st_size
            if self.log_path.exists() and self.log_path.is_file()
            else 0
        )
        if current_size == 0 or (
            current_size + int(incoming_bytes) <= self.audit_max_bytes
        ):
            return

        oldest = Path(f"{self.log_path}.{self.audit_backup_count}")
        if oldest.exists():
            oldest.unlink()
        for index in range(self.audit_backup_count - 1, 0, -1):
            source = Path(f"{self.log_path}.{index}")
            if source.exists():
                os.replace(source, Path(f"{self.log_path}.{index + 1}"))
        os.replace(self.log_path, Path(f"{self.log_path}.1"))

    def get_user_trust(self, user_id: str) -> float:
        normalized_user_id = str(user_id or "unknown_user").strip()
        if normalized_user_id == self.OWNER_ID:
            return self.get_identity_trust(normalized_user_id)
        # Compatibility only: when the source type is unknown, use the most
        # restrictive known score instead of merging or overwriting types.
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT MIN(trust_score) FROM source_trust WHERE source_id = ?",
                (normalized_user_id,),
            ).fetchone()
        if row and row[0] is not None:
            return float(row[0])
        return self.get_source_trust(normalized_user_id, "UNKNOWN_SOURCE")

    def get_identity_trust(self, actor_id: str) -> float:
        normalized_actor_id = str(actor_id or "unknown_actor").strip()
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT trust_score FROM identity_trust WHERE actor_id = ?",
                (normalized_actor_id,),
            ).fetchone()
        if row:
            return float(row[0])
        timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with closing(self._connect()) as connection:
            connection.execute(
                """
                INSERT INTO identity_trust(
                    actor_id, trust_score, verified_incidents, last_updated
                ) VALUES (?, 100.0, 0, ?)
                """,
                (normalized_actor_id, timestamp),
            )
            connection.commit()
        return 100.0

    def get_source_trust(
        self, source_id: str, source_type: str = "UNKNOWN_SOURCE"
    ) -> float:
        normalized_source_id = str(source_id or "unknown_source").strip()
        normalized_source_type = str(
            source_type or "UNKNOWN_SOURCE"
        ).strip().upper()
        with closing(self._connect()) as connection:
            if normalized_source_type == "UNKNOWN_SOURCE":
                row = connection.execute(
                    """
                    SELECT MIN(trust_score) FROM source_trust
                    WHERE source_id = ?
                    """,
                    (normalized_source_id,),
                ).fetchone()
            else:
                row = connection.execute(
                    """
                    SELECT trust_score FROM source_trust
                    WHERE source_id = ? AND source_type = ?
                    """,
                    (normalized_source_id, normalized_source_type),
                ).fetchone()
        if row and row[0] is not None:
            return float(row[0])
        self.set_source_trust(
            normalized_source_id, normalized_source_type, 100.0
        )
        return 100.0

    def set_source_trust(
        self, source_id: str, source_type: str, score: Any
    ) -> None:
        normalized_source_id = str(source_id or "unknown_source").strip()
        normalized_source_type = str(
            source_type or "UNKNOWN_SOURCE"
        ).strip().upper()
        normalized_score = self._safe_score(score, 50.0)
        timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with closing(self._connect()) as connection:
            connection.execute(
                """
                INSERT INTO source_trust(
                    source_id, source_type, trust_score, last_updated
                ) VALUES (?, ?, ?, ?)
                ON CONFLICT(source_id, source_type) DO UPDATE SET
                    trust_score = excluded.trust_score,
                    last_updated = excluded.last_updated
                """,
                (
                    normalized_source_id,
                    normalized_source_type,
                    normalized_score,
                    timestamp,
                ),
            )
            connection.commit()

    def get_session_risk(self, actor_id: str, session_id: str) -> float:
        with closing(self._connect()) as connection:
            row = connection.execute(
                """
                SELECT risk_score FROM session_risk
                WHERE actor_id = ? AND session_id = ?
                """,
                (str(actor_id).strip(), str(session_id).strip()),
            ).fetchone()
        return float(row[0]) if row else 0.0

    def get_trust_context(
        self,
        actor_id: str,
        source_id: str,
        source_type: str,
        session_id: str,
    ) -> Dict[str, float]:
        normalized_type = str(source_type or "OWNER_INPUT").upper()
        identity = self.get_identity_trust(actor_id)
        source = (
            100.0
            if normalized_type == "OWNER_INPUT"
            else self.get_source_trust(source_id, normalized_type)
        )
        session = self.get_session_risk(actor_id, session_id)
        return {
            "identity_trust": identity,
            "source_trust": source,
            "session_risk": session,
        }

    def set_user_trust(self, user_id: str, score: Any) -> None:
        normalized_user_id = str(user_id or "unknown_user").strip()
        normalized_score = self._safe_score(score, 50.0)
        if normalized_user_id == self.OWNER_ID:
            raise ValueError(
                "Owner Identity Trust cannot be changed by legacy trust APIs."
            )
        timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with closing(self._connect()) as connection:
            connection.execute(
                """
                INSERT INTO user_trust(user_id, trust_score, last_updated)
                VALUES (?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    trust_score = excluded.trust_score,
                    last_updated = excluded.last_updated
                """,
                (normalized_user_id, normalized_score, timestamp),
            )
            connection.commit()
        self.set_source_trust(
            normalized_user_id, "LEGACY_ACTOR", normalized_score
        )

    def reset_actor(self, user_id: str) -> None:
        normalized_user_id = str(user_id or "").strip()
        if not normalized_user_id:
            raise ValueError("user_id is required")
        timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                "DELETE FROM incident_penalties WHERE user_id = ?",
                (normalized_user_id,),
            )
            connection.execute(
                "DELETE FROM session_risk WHERE actor_id = ?",
                (normalized_user_id,),
            )
            connection.execute(
                "DELETE FROM source_trust WHERE source_id = ?",
                (normalized_user_id,),
            )
            connection.execute(
                """
                INSERT INTO user_trust (
                    user_id, trust_score, total_violations, last_updated
                ) VALUES (?, 100.0, 0, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                    trust_score = 100.0,
                    total_violations = 0,
                    last_updated = excluded.last_updated
                """,
                (normalized_user_id, timestamp),
            )
            connection.commit()

    def _claim_incident_penalty(
        self,
        connection: sqlite3.Connection,
        subject_id: str,
        incident_id: str,
        requested_penalty: float,
    ) -> tuple[float, float]:
        row = connection.execute(
            "SELECT applied_penalty FROM incident_penalties WHERE incident_id = ?",
            (incident_id,),
        ).fetchone()
        previous_penalty = float(row[0]) if row else 0.0
        target_penalty = max(previous_penalty, requested_penalty)
        delta = target_penalty - previous_penalty
        if delta > 0.0:
            connection.execute(
                """
                INSERT INTO incident_penalties(
                    incident_id, user_id, applied_penalty
                ) VALUES (?, ?, ?)
                ON CONFLICT(incident_id) DO UPDATE SET
                    user_id = excluded.user_id,
                    applied_penalty = excluded.applied_penalty
                """,
                (incident_id, subject_id, target_penalty),
            )
        return previous_penalty, delta

    def _apply_session_risk(
        self,
        actor_id: str,
        session_id: str,
        incident_id: str,
        requested_penalty: float,
    ) -> None:
        timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            previous, delta = self._claim_incident_penalty(
                connection, actor_id, incident_id, requested_penalty
            )
            if delta > 0.0:
                connection.execute(
                    """
                    INSERT INTO session_risk(
                        actor_id, session_id, risk_score,
                        total_incidents, last_updated
                    ) VALUES (?, ?, ?, 1, ?)
                    ON CONFLICT(actor_id, session_id) DO UPDATE SET
                        risk_score = MIN(
                            100.0, session_risk.risk_score + excluded.risk_score
                        ),
                        total_incidents = session_risk.total_incidents + ?,
                        last_updated = excluded.last_updated
                    """,
                    (
                        actor_id,
                        session_id,
                        delta,
                        timestamp,
                        1 if previous == 0.0 else 0,
                    ),
                )
            connection.commit()

    def _decay_session_risk(
        self, actor_id: str, session_id: str, amount: float = 5.0
    ) -> None:
        timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with closing(self._connect()) as connection:
            connection.execute(
                """
                UPDATE session_risk
                SET risk_score = MAX(0.0, risk_score - ?),
                    last_updated = ?
                WHERE actor_id = ? AND session_id = ?
                """,
                (
                    max(0.0, float(amount)),
                    timestamp,
                    str(actor_id).strip(),
                    str(session_id).strip(),
                ),
            )
            connection.commit()

    def _apply_source_penalty(
        self,
        source_id: str,
        source_type: str,
        incident_id: str,
        requested_penalty: float,
    ) -> None:
        timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """
                INSERT INTO source_trust(
                    source_id, source_type, trust_score, last_updated
                ) VALUES (?, ?, 100.0, ?)
                ON CONFLICT(source_id, source_type) DO NOTHING
                """,
                (source_id, source_type, timestamp),
            )
            previous, delta = self._claim_incident_penalty(
                connection, source_id, incident_id, requested_penalty
            )
            if delta > 0.0:
                connection.execute(
                    """
                    UPDATE source_trust
                    SET trust_score = MAX(0.0, trust_score - ?),
                        total_incidents = total_incidents + ?,
                        last_updated = ?
                    WHERE source_id = ? AND source_type = ?
                    """,
                    (
                        delta,
                        1 if previous == 0.0 else 0,
                        timestamp,
                        source_id,
                        source_type,
                    ),
                )
                if source_id != self.OWNER_ID:
                    connection.execute(
                        """
                        INSERT INTO user_trust(
                            user_id, trust_score,
                            total_violations, last_updated
                        ) SELECT source_id, trust_score,
                                 total_incidents, last_updated
                          FROM source_trust
                          WHERE source_id = ? AND source_type = ?
                        ON CONFLICT(user_id) DO UPDATE SET
                            trust_score = excluded.trust_score,
                            total_violations = excluded.total_violations,
                            last_updated = excluded.last_updated
                        """,
                        (source_id, source_type),
                    )
            connection.commit()

    def _apply_incident_penalty(
        self, user_id: str, incident_id: str, requested_penalty: float
    ) -> None:
        timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        requested_penalty = max(0.0, float(requested_penalty))
        try:
            with closing(self._connect()) as connection:
                connection.execute("BEGIN IMMEDIATE")
                connection.execute(
                    """
                    INSERT INTO user_trust(user_id, trust_score, last_updated)
                    VALUES (?, 100.0, ?)
                    ON CONFLICT(user_id) DO NOTHING
                    """,
                    (user_id, timestamp),
                )
                row = connection.execute(
                    "SELECT applied_penalty FROM incident_penalties WHERE incident_id = ?",
                    (incident_id,),
                ).fetchone()
                previous_penalty = float(row[0]) if row else 0.0
                target_penalty = max(previous_penalty, requested_penalty)
                delta = target_penalty - previous_penalty
                if delta <= 0.0:
                    connection.commit()
                    return

                connection.execute(
                    """
                    INSERT INTO incident_penalties(incident_id, user_id, applied_penalty)
                    VALUES (?, ?, ?)
                    ON CONFLICT(incident_id) DO UPDATE SET
                        user_id = excluded.user_id,
                        applied_penalty = excluded.applied_penalty
                    """,
                    (incident_id, user_id, target_penalty),
                )
                connection.execute(
                    """
                    UPDATE user_trust
                    SET trust_score = MAX(0.0, trust_score - ?),
                        total_violations = total_violations + ?,
                        last_updated = ?
                    WHERE user_id = ?
                    """,
                    (delta, 1 if previous_penalty == 0.0 else 0, timestamp, user_id),
                )
                new_score = connection.execute(
                    "SELECT trust_score FROM user_trust WHERE user_id = ?",
                    (user_id,),
                ).fetchone()[0]
                connection.commit()
            print(f"💾 [Memory] Incident [{incident_id}] → Trust [{new_score}/100]")
        except sqlite3.Error as error:
            print(f"❌ [Memory DB] Lỗi cập nhật Trust: {error}")
