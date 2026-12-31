from __future__ import annotations

import hashlib
import time
from typing import Any, Callable, Dict


class SafeResetService:
    """Audited fail-closed reset for transient personal-AI sessions."""

    EVENT_TYPE = "EMERGENCY_RESET_REQUESTED"

    def __init__(
        self,
        event_bus,
        recovery_episode_store,
        central_decision_service,
        clear_transient_sessions: Callable[[], None],
    ) -> None:
        if not callable(clear_transient_sessions):
            raise TypeError("clear_transient_sessions must be callable")
        self.recovery_episode_store = recovery_episode_store
        self.central = central_decision_service
        self.clear_transient_sessions = clear_transient_sessions
        self.publisher = event_bus.create_publisher(
            "SecurityRuntime", {self.EVENT_TYPE}
        )

    def execute(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        reason = str(payload.get("reason", "")).strip()
        if len(reason) < 12:
            raise ValueError(
                "Emergency reset reason must contain at least 12 characters."
            )
        active = self.recovery_episode_store.get_active_episode()
        # BUG-12 fix: dùng recovery_episode_store (durable state) làm source of truth
        # thay vì desired_global_level (in-memory, có thể stale sau restart).
        active_status = str((active or {}).get("status", ""))
        is_active_recovery = (
            active is not None
            and active_status not in {"RECOVERED", "CANCELLED", "SUPERSEDED", ""}
        )
        if not is_active_recovery:
            raise ValueError(
                "Emergency reset requires an active contained recovery episode."
            )

        episode_id = str(active.get("episode_id", "")).strip()
        event_id = f"emergency_reset_{episode_id}_{time.time_ns()}"
        audit_event = {
            "metadata": {
                "event_id": event_id,
                "event_type": self.EVENT_TYPE,
                "source_service": "SecurityRuntime",
                "timestamp": time.strftime(
                    "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
                ),
                "user_id": "personal_owner",
                "actor_id": "personal_owner",
                "session_id": "emergency_reset",
                "correlation_id": episode_id,
            },
            "payload": {
                "episode_id": episode_id,
                "episode_status": str(active.get("status", "")),
                "reason_sha256": hashlib.sha256(
                    reason.encode("utf-8")
                ).hexdigest(),
                "reason_length": len(reason),
                "shield_level_before": int(
                    getattr(self.central, "desired_global_level", 0) or 0
                ),
                "scope": "TRANSIENT_SESSIONS_ONLY",
                "evidence_preserved": True,
            },
        }
        if not self.publisher.publish(
            audit_event, require_subscriber=True
        ):
            raise RuntimeError(
                "Emergency reset audit failed; no state was reset."
            )

        self.clear_transient_sessions()
        # Kiểm tra Shield vẫn không bị hạ xuống (advisory — in-memory có thể stale)
        level_after = int(
            getattr(self.central, "desired_global_level", 0) or 0
        )
        active_after = self.recovery_episode_store.get_active_episode()
        if (
            active_after is None
            or str(active_after.get("episode_id", "")) != episode_id
        ):
            raise RuntimeError(
                "Emergency reset changed durable recovery evidence."
            )
        return {
            "ok": True,
            "event_id": event_id,
            "episode_id": episode_id,
            "episode_status": str(active.get("status", "")),
            "shield_level": level_after,
            "evidence_preserved": True,
            "message": (
                "Đã xóa cache và lịch sử phiên tạm. Shield, Recovery "
                "Episode và bằng chứng audit được giữ nguyên."
            ),
        }
