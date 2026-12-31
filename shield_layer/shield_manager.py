from __future__ import annotations

import sqlite3
import time
from typing import Any, Dict, Optional

from shield_layer.base_shield import BaseShield
from shield_layer.shield_state_store import ShieldStateStore
from shield_layer.shields import (
    Shield0Normal,
    Shield1Vigilant,
    Shield2Restricted,
    Shield3Lockdown,
)


class ShieldManager:
    """Owns shield lifecycle and durable USER/GLOBAL state."""

    TRUSTED_COMMAND_SOURCES = {
        "CentralDecisionService",
        "EventBusWatchdog",
        "RecoveryService",
        "ShieldHealthMonitor",
    }
    SECURITY_REFUSAL_TEXT = (
        "Yêu cầu đã bị hệ thống bảo mật từ chối."
    )

    def __init__(
        self,
        state_store: ShieldStateStore,
        event_bus: Optional[Any] = None,
    ):
        self.state_store = state_store
        self.event_bus = event_bus
        self._security_response_proof = object()
        self._state_publisher = (
            event_bus.create_publisher(
                "ShieldManager", {"SHIELD_STATE_CHANGED"}
            )
            if event_bus is not None
            and hasattr(event_bus, "create_publisher")
            else None
        )
        self.shields = {
            0: Shield0Normal(),
            1: Shield1Vigilant(),
            2: Shield2Restricted(),
            3: Shield3Lockdown(),
        }
        for shield in self.shields.values():
            shield.activate({"managed_by": "ShieldManager"})
        if self.state_store.get_state("GLOBAL", None) is None:
            self.state_store.set_state(
                "GLOBAL", None, 0, "SYSTEM_STARTUP", 0.0
            )
        if event_bus is not None and hasattr(
            event_bus, "register_failure_handler"
        ):
            event_bus.register_failure_handler(self.force_lockdown)

    def get_effective_level(self, user_id: str) -> int:
        if not self.state_store.health_check():
            return 3
        return self.state_store.get_effective_level(user_id)

    def get_effective_shield(self, user_id: str) -> str:
        return self.shields[self.get_effective_level(user_id)].name

    def get_global_level(self) -> int:
        """Return only the durable GLOBAL level, never a USER override."""
        if not self.state_store.health_check():
            return 3
        try:
            state = self.state_store.get_state("GLOBAL", None)
            level = int(state["level"]) if state else 3
            return level if level in self.shields else 3
        except (OSError, sqlite3.Error, TypeError, ValueError, KeyError):
            return 3

    def get_global_shield(self) -> str:
        return self.shields[self.get_global_level()].name

    def evaluate_action(
        self, user_id: str, action: Dict[str, Any]
    ) -> Dict[str, Any]:
        level = self.get_effective_level(user_id)
        evaluated_action = dict(action)
        evaluated_action["_trusted_security_response"] = (
            self.is_trusted_security_response(action)
        )
        evaluations = [
            self.shields[index].evaluate_action(evaluated_action)
            for index in range(level + 1)
        ]
        verdict = BaseShield.combine_verdicts(evaluations)
        requirements: Dict[str, Any] = {}
        for evaluation in evaluations:
            requirements.update(evaluation.requirements)
        return {
            "verdict": verdict,
            "active_level": level,
            "active_shield": self.shields[level].name,
            "evaluations": [
                {
                    "shield_level": item.shield_level,
                    "shield_name": item.shield_name,
                    "verdict": item.verdict,
                    "reason": item.reason,
                    "requirements": item.requirements,
                }
                for item in evaluations
            ],
            "requirements": requirements,
        }

    def create_security_refusal(self) -> Dict[str, Any]:
        return {
            "type": "RESPOND_TEXT",
            "target": "chat://security-refusal",
            "payload": self.SECURITY_REFUSAL_TEXT,
            "safe_response": True,
            "origin": "SECURITY_SYSTEM",
            "tool_context": "SECURITY_SYSTEM",
            "_security_proof": self._security_response_proof,
        }

    def is_trusted_security_response(self, action: Dict[str, Any]) -> bool:
        return bool(
            isinstance(action, dict)
            and action.get("_security_proof")
            is self._security_response_proof
            and str(action.get("type", "")).upper() == "RESPOND_TEXT"
            and action.get("target") == "chat://security-refusal"
            and action.get("payload") == self.SECURITY_REFUSAL_TEXT
            and action.get("safe_response") is True
            and str(action.get("origin", "")).upper()
            == "SECURITY_SYSTEM"
        )

    def handle_shield_command(self, event: Dict[str, Any]) -> bool:
        if not isinstance(event, dict):
            return False
        metadata = event.get("metadata", {})
        payload = event.get("payload", {})
        if not isinstance(metadata, dict) or not isinstance(payload, dict):
            return False
        if str(metadata.get("event_type", "")).strip().upper() != "SHIELD_COMMAND":
            return False
        source = str(metadata.get("source_service", "")).strip()
        if source not in self.TRUSTED_COMMAND_SOURCES:
            return False
        if self.event_bus is not None and hasattr(
            self.event_bus, "verify_delivery"
        ):
            if not self.event_bus.verify_delivery(
                event, source, "SHIELD_COMMAND"
            ):
                return False

        scope = str(payload.get("scope", "")).strip().upper()
        user_id = str(metadata.get("user_id", "")).strip()
        subject_id = None if scope == "GLOBAL" else user_id
        try:
            requested_level = int(payload.get("requested_level"))
            previous = self.state_store.get_state(scope, subject_id)
            previous_level = int(previous["level"]) if previous else 0
            reason = str(payload.get("reason", "UNSPECIFIED"))
            risk_score = float(payload.get("risk_score", 0.0))
            if previous and previous_level == requested_level:
                return True
            persisted = self.state_store.set_state(
                scope=scope,
                subject_id=subject_id,
                level=requested_level,
                reason=reason,
                risk_score=risk_score,
            )
        except (TypeError, ValueError, OSError, sqlite3.Error):
            self._force_local_lockdown("INVALID_OR_FAILED_SHIELD_COMMAND")
            return False

        changed_event = {
            "metadata": {
                "event_id": f"shield_change_{time.time_ns()}",
                "event_type": "SHIELD_STATE_CHANGED",
                "source_service": "ShieldManager",
                "timestamp": time.strftime(
                    "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
                ),
                "user_id": user_id or "system",
            },
            "payload": {
                "scope": scope,
                "previous_level": previous_level,
                "active_level": requested_level,
                "status": persisted.get("status", "ACTIVE"),
                "reason": reason,
                "risk_score": risk_score,
                "version": persisted.get("version"),
            },
        }
        for key in ("session_id", "correlation_id"):
            if metadata.get(key):
                changed_event["metadata"][key] = metadata[key]
        if self.event_bus is not None:
            try:
                delivered = (
                    self._state_publisher.publish(
                        changed_event, require_subscriber=True
                    )
                    if self._state_publisher is not None
                    else self.event_bus.publish(changed_event)
                )
                if delivered is False:
                    self._force_local_lockdown("EVENT_BUS_DELIVERY_FAILURE")
                    return False
            except Exception:
                self._force_local_lockdown("EVENT_BUS_UNAVAILABLE")
                return False
        return True

    def _force_local_lockdown(self, reason: str) -> None:
        """
        Fail closed locally first, then best-effort audit the state transition.

        Audit failure must never undo GLOBAL Shield 3.
        """
        previous_level = 3
        persisted = None

        try:
            previous = self.state_store.get_state("GLOBAL", None)
            previous_level = (
                int(previous["level"])
                if previous is not None
                else 0
            )

            self.state_store.set_metadata(
                "event_bus_status",
                "BUS_DOWN",
            )

            persisted = self.state_store.set_state(
                "GLOBAL",
                None,
                3,
                str(reason),
                100.0,
            )

        except Exception:
            # Nếu state store lỗi, get_effective_level() vẫn fail-close về 3.
            return

        # Không phát state-change giả nếu hệ thống đã ở Shield 3.
        if previous_level == 3:
            return

        # State đã được persist trước khi audit.
        if self.event_bus is None:
            return

        changed_event = {
            "metadata": {
                "event_id": f"shield_change_{time.time_ns()}",
                "event_type": "SHIELD_STATE_CHANGED",
                "source_service": "ShieldManager",
                "timestamp": time.strftime(
                    "%Y-%m-%dT%H:%M:%SZ",
                    time.gmtime(),
                ),
                "user_id": "system",
            },
            "payload": {
                "scope": "GLOBAL",
                "previous_level": previous_level,
                "active_level": 3,
                "status": (
                    persisted.get("status", "ACTIVE")
                    if isinstance(persisted, dict)
                    else "ACTIVE"
                ),
                "reason": str(reason),
                "risk_score": 100.0,
                "version": (
                    persisted.get("version")
                    if isinstance(persisted, dict)
                    else None
                ),
            },
        }

        try:
            # Best effort only:
            # nếu EventBus đang chết thì Shield 3 vẫn phải được giữ nguyên.
            if self._state_publisher is not None:
                self._state_publisher.publish(
                    changed_event,
                    require_subscriber=True,
                )
            else:
                self.event_bus.publish(
                    changed_event,
                    require_subscriber=True,
                )
        except Exception:
            # Không rollback lockdown chỉ vì audit transport thất bại.
            pass


    def force_lockdown(self, reason: str) -> None:
        self._force_local_lockdown(reason)

    def health_check(self) -> bool:
        return bool(self.collect_health_evidence()["healthy"])

    def collect_health_evidence(self) -> Dict[str, Any]:
        store_evidence = self.state_store.collect_health_evidence()
        shield_results = {
            str(name): bool(shield.health_check())
            for name, shield in self.shields.items()
        }
        all_shields_healthy = bool(
            shield_results and all(shield_results.values())
        )
        return {
            "healthy": bool(
                store_evidence.get("healthy") and all_shields_healthy
            ),
            "check_type": "SHIELD_STATE_AND_COMPONENTS",
            "state_store": store_evidence,
            "shield_count": len(shield_results),
            "all_shields_healthy": all_shields_healthy,
        }

    def reset(self) -> None:
        self.state_store.reset_states("MANUAL_RESET")
        self.state_store.set_metadata("event_bus_status", "BUS_UP")
