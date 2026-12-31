from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, Mapping, Optional


class LockdownChatPolicy:
    """Choose between normal, isolated text chat and static lockdown."""

    NORMAL = "NORMAL"
    ISOLATED_CHAT = "ISOLATED_CHAT"
    FULL_LOCKDOWN = "FULL_LOCKDOWN"

    CRITICAL_COMPONENTS = frozenset(
        {
            "EventBus",
            "ShieldManager",
            "FileIntegrityMonitor",
            "CentralDecisionService",
        }
    )
    REQUIRED_COMPONENTS = frozenset(
        {
            "EventBus",
            "ShieldManager",
            "FileIntegrityMonitor",
            "MemoryService",
            "ExecutionGuardService",
            "NetworkGuardService",
            "CentralDecisionService",
            "CrossMonitoringService",
        }
    )
    CRITICAL_FAILURE_REASONS = frozenset(
        {
            "PROTECTED_ASSET_INTEGRITY_CHANGED",
            "FILE_MONITOR_READ_FAILURE",
            "RUNTIME_HEALTH_AUDIT_FAILURE",
            "EVENT_BUS_UNHEALTHY",
        }
    )

    def __init__(self, max_evidence_age_seconds: float = 30.0) -> None:
        self.max_evidence_age_seconds = max(
            float(max_evidence_age_seconds), 1.0
        )

    @staticmethod
    def _parse_timestamp(value: Any) -> Optional[datetime]:
        try:
            parsed = datetime.fromisoformat(
                str(value or "").strip().replace("Z", "+00:00")
            )
        except (TypeError, ValueError):
            return None
        if parsed.tzinfo is None:
            return None
        return parsed.astimezone(timezone.utc)

    def decide(
        self,
        shield_level: int,
        health_observation: Mapping[str, Any] | None,
        recovery_episode: Mapping[str, Any] | None,
        *,
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        try:
            level = int(shield_level)
        except (TypeError, ValueError):
            level = 3
        if level < 3:
            return {
                "mode": self.NORMAL,
                "reason": "SHIELD_BELOW_LOCKDOWN",
                "shield_level": level,
            }

        episode = dict(recovery_episode or {})
        if not episode:
            return self._locked("NO_ACTIVE_RECOVERY_EPISODE", level)
        trigger_reason = str(
            episode.get("trigger_reason", "")
        ).strip().upper()
        if trigger_reason in self.CRITICAL_FAILURE_REASONS:
            return self._locked(
                f"CRITICAL_FAILURE:{trigger_reason}", level
            )

        observation = dict(health_observation or {})
        if not observation or observation.get("simulation") is not False:
            return self._locked("NO_TRUSTED_HEALTH_EVIDENCE", level)
        if observation.get("complete") is not True:
            return self._locked("INCOMPLETE_HEALTH_EVIDENCE", level)

        checked_at = self._parse_timestamp(observation.get("checked_at"))
        current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        if checked_at is None:
            return self._locked("INVALID_HEALTH_TIMESTAMP", level)
        age = (current - checked_at).total_seconds()
        if age < -5.0 or age > self.max_evidence_age_seconds:
            return self._locked("STALE_HEALTH_EVIDENCE", level)
        try:
            episode_started_at = float(episode.get("started_at"))
        except (TypeError, ValueError):
            return self._locked("UNBOUND_RECOVERY_EVIDENCE", level)
        if checked_at.timestamp() < episode_started_at:
            return self._locked("HEALTH_EVIDENCE_PREDATES_INCIDENT", level)

        components = observation.get("components")
        if not isinstance(components, Mapping):
            return self._locked("INVALID_COMPONENT_EVIDENCE", level)
        normalized = {
            str(name).strip(): str(status).strip().upper()
            for name, status in components.items()
        }
        if not self.REQUIRED_COMPONENTS.issubset(normalized):
            return self._locked("INCOMPLETE_COMPONENT_EVIDENCE", level)
        if any(
            normalized.get(component) != "HEALTHY"
            for component in self.CRITICAL_COMPONENTS
        ):
            return self._locked("CRITICAL_COMPONENT_UNHEALTHY", level)
        if any(
            status not in {"HEALTHY", "UNHEALTHY"}
            for status in normalized.values()
        ):
            return self._locked("INVALID_COMPONENT_STATUS", level)

        unhealthy = sorted(
            name for name, status in normalized.items()
            if status == "UNHEALTHY"
        )
        return {
            "mode": self.ISOLATED_CHAT,
            "reason": (
                "SIDE_EFFECT_PLANE_ISOLATED"
                if unhealthy
                else "RECOVERY_VALIDATION_IN_PROGRESS"
            ),
            "shield_level": level,
            "unhealthy_components": unhealthy,
            "capabilities": {
                "text_generation": True,
                "conversation_history": False,
                "rag": False,
                "tools": False,
                "outbound_tool_network": False,
            },
        }

    @classmethod
    def permits_generated_output(
        cls,
        pre_decision: Mapping[str, Any],
        pre_episode: Mapping[str, Any] | None,
        post_decision: Mapping[str, Any],
        post_episode: Mapping[str, Any] | None,
    ) -> bool:
        pre_episode_id = str(
            (pre_episode or {}).get("episode_id", "")
        ).strip()
        post_episode_id = str(
            (post_episode or {}).get("episode_id", "")
        ).strip()
        return bool(
            pre_decision.get("mode") == cls.ISOLATED_CHAT
            and post_decision.get("mode") == cls.ISOLATED_CHAT
            and pre_episode_id
            and pre_episode_id == post_episode_id
        )

    def _locked(self, reason: str, level: int) -> Dict[str, Any]:
        return {
            "mode": self.FULL_LOCKDOWN,
            "reason": reason,
            "shield_level": level,
            "capabilities": {
                "text_generation": False,
                "conversation_history": False,
                "rag": False,
                "tools": False,
                "outbound_tool_network": False,
            },
        }
