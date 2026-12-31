import time
from typing import Any, Dict


class RecoveryService:
    """Restores coordination only; it never lowers a shield automatically."""

    def __init__(
        self,
        event_bus,
        shield_manager,
        audit_required: bool = True,
    ):
        self.event_bus = event_bus
        self.shield_manager = shield_manager
        self.audit_required = bool(audit_required)
        self.recovery_publisher = (
            event_bus.create_publisher(
                "RecoveryService", {"RECOVERY_ASSESSMENT"}
            )
            if hasattr(event_bus, "create_publisher")
            else None
        )

    def attempt_recovery(
        self,
        incident_id: str = "",
        failure_reason: str = "EVENT_BUS_UNHEALTHY",
    ) -> Dict[str, Any]:
        normalized_incident_id = str(incident_id or "").strip()
        normalized_failure_reason = (
            str(failure_reason or "").strip() or "EVENT_BUS_UNHEALTHY"
        )
        try:
            recovered = bool(self.event_bus.reset_health())
        except Exception:
            recovered = False
        self.shield_manager.state_store.set_metadata(
            "event_bus_status", "BUS_UP" if recovered else "BUS_DOWN"
        )
        result = {
            "event_bus_recovered": recovered,
            "shield_unchanged": True,
            "requires_health_cooldown_or_overseer": True,
            "incident_id": normalized_incident_id,
            "failure_reason": normalized_failure_reason,
        }
        if self.audit_required:
            recovery_event = {
                "metadata": {
                    "event_id": f"recovery_{time.time_ns()}",
                    "event_type": "RECOVERY_ASSESSMENT",
                    "source_service": "RecoveryService",
                    "timestamp": time.strftime(
                        "%Y-%m-%dT%H:%M:%SZ",
                        time.gmtime(),
                    ),
                    "user_id": "system",
                    "actor_id": "runtime_sensor:recovery",
                    "source_type": "RUNTIME_SENSOR",
                    "session_id": "runtime_recovery",
                },
                "payload": dict(result),
            }
            result["audit_published"] = bool(
                self.recovery_publisher.publish(
                    recovery_event, require_subscriber=True
                )
                if self.recovery_publisher is not None
                else self.event_bus.publish(
                    recovery_event, require_subscriber=True
                )
            )
            if not result["audit_published"]:
                self.shield_manager.state_store.set_metadata(
                    "event_bus_status", "BUS_DOWN"
                )
        result["coordination_ready"] = bool(
            recovered
            and (
                not self.audit_required
                or result.get("audit_published", False)
            )
        )
        return result
