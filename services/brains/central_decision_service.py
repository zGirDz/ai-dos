import hashlib
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Any, DefaultDict, Deque, Dict, Optional, Set

from services.monitoring.runtime_health_proof import (
    verify_runtime_health_proof,
)


class CentralDecisionService:
    """Aggregates risk while keeping user incidents separate from system risk."""

    RUNTIME_HEALTH_SOURCE = "RuntimeHealthMonitor"
    RUNTIME_HEALTH_MAX_AGE_SECONDS = 30.0
    RUNTIME_HEALTH_FUTURE_TOLERANCE_SECONDS = 5.0
    RUNTIME_REQUIRED_COMPONENTS = frozenset(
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

    SHIELDS = (
        "Shield 0 (Normal)",
        "Shield 1 (Vigilant)",
        "Shield 2 (Restricted)",
        "Shield 3 (Locked Down)",
    )

    def __init__(
        self,
        event_bus,
        risk_ttl_seconds: float = 900.0,
        strict_cooldown_events: int = 3,
        normal_cooldown_events: int = 6,
        recovery_episode_store=None,
    ):
        self.event_bus = event_bus
        self.recovery_episode_store = recovery_episode_store
        self.shield_publisher = (
            event_bus.create_publisher(
                "CentralDecisionService", {"SHIELD_COMMAND"}
            )
            if hasattr(event_bus, "create_publisher")
            else None
        )
        self.policy_publisher = (
            event_bus.create_publisher(
                "CentralDecisionService", {"POLICY_COMMAND"}
            )
            if hasattr(event_bus, "create_publisher")
            else None
        )
        self.owner_recovery_publisher = (
            event_bus.create_publisher(
                "CentralDecisionService", {"OWNER_RECOVERY_CONFIRMATION"}
            )
            if hasattr(event_bus, "create_publisher")
            else None
        )
        self.global_risk_score = 0.0
        self.system_risk_score = 0.0
        self.threat_trend = "STABLE"
        # Desired levels are decisions, not runtime shield state.
        self.desired_global_level = 0
        self.user_risk_scores: Dict[str, float] = {}
        self.user_risk_updated_at: Dict[str, float] = {}
        self.desired_user_levels: Dict[str, int] = {}
        self.user_recent_scores: DefaultDict[str, Deque[float]] = defaultdict(
            lambda: deque([0.0], maxlen=5)
        )
        self.user_safe_streaks: DefaultDict[str, int] = defaultdict(int)
        self.system_safe_cycles = 0
        self.system_healthy_services: Set[str] = set()
        self.processed_event_ids: Set[str] = set()
        self.processed_runtime_health_event_ids: Set[str] = set()
        self.processed_recovery_event_ids: Set[str] = set()
        # Step 1 only observes trusted runtime-health reports. These fields do
        # not lower System Risk or emit Shield commands; the durable recovery
        # state machine owns that decision in the next step.
        self.runtime_health_reports_seen = 0
        self.runtime_healthy_streak = 0
        self.last_runtime_health_observation: Dict[str, Any] = {}
        self.active_recovery_episode: Optional[Dict[str, Any]] = None
        self.risk_ttl_seconds = max(float(risk_ttl_seconds), 1.0)
        self.strict_cooldown_events = max(int(strict_cooldown_events), 1)
        self.normal_cooldown_events = max(
            int(normal_cooldown_events), self.strict_cooldown_events + 1
        )
        self.last_policy_command: Dict[str, str] = {}
        self.service_weights = {
            "PerceptionService": 0.25,
            "ExecutionGuardService": 0.30,
            "NetworkGuardService": 0.25,
            "CrossMonitoringService": 0.20,
        }
        self._hydrate_recovery_state()

    def _hydrate_recovery_state(self) -> None:
        if self.recovery_episode_store is None:
            self.active_recovery_episode = None
            return
        active = self.recovery_episode_store.get_active_episode()
        self.active_recovery_episode = active
        if active is None:
            return
        self.system_risk_score = 100.0
        self.global_risk_score = max(self.global_risk_score, 100.0)
        integrity_active = bool(
            int(active.get("integrity_applied", 0) or 0) == 1
            and active.get("status") == "AWAITING_OWNER"
        )
        restricted_active = bool(
            int(active.get("restricted_applied", 0) or 0) == 1
            and active.get("status")
            in {"READY_FOR_RESTRICTED", "AWAITING_OWNER"}
        )
        self.desired_global_level = (
            1 if integrity_active else (2 if restricted_active else 3)
        )
        self.runtime_healthy_streak = int(
            active.get("healthy_evidence_count", 0)
        )

    @staticmethod
    def _safe_score(value: Any, default: float = 0.0) -> float:
        try:
            return max(0.0, min(float(value), 100.0))
        except (TypeError, ValueError):
            return default

    @classmethod
    def _shield_for_score(cls, score: float) -> str:
        if score <= 25.0:
            return cls.SHIELDS[0]
        if score <= 50.0:
            return cls.SHIELDS[1]
        if score <= 75.0:
            return cls.SHIELDS[2]
        return cls.SHIELDS[3]

    def get_desired_level(self, user_id: str) -> int:
        return max(
            self.desired_global_level,
            self.desired_user_levels.get(str(user_id), 0),
        )

    def health_check(self) -> bool:
        return bool(self.collect_health_evidence()["healthy"])

    def collect_health_evidence(self) -> Dict[str, Any]:
        handler_available = callable(
            getattr(self, "handle_incoming_event", None)
        )
        if not callable(getattr(self, "handle_incoming_event", None)):
            handler_available = False
        recovery_store_configured = self.recovery_episode_store is not None
        recovery_store_healthy = False
        if recovery_store_configured:
            health_check = getattr(
                self.recovery_episode_store, "health_check", None
            )
            recovery_store_healthy = bool(
                callable(health_check) and health_check()
            )
        return {
            "healthy": bool(
                handler_available
                and recovery_store_configured
                and recovery_store_healthy
            ),
            "check_type": "CENTRAL_AND_RECOVERY_STORE",
            "handler_available": handler_available,
            "recovery_store_configured": recovery_store_configured,
            "recovery_store_healthy": recovery_store_healthy,
        }

    def handle_incoming_event(self, event: Dict[str, Any]) -> None:
        if not isinstance(event, dict):
            return
        metadata = event.get("metadata", {})
        payload = event.get("payload", {})
        if not isinstance(metadata, dict) or not isinstance(payload, dict):
            return
        event_type = str(metadata.get("event_type", "")).strip().upper()
        source = str(metadata.get("source_service", "")).strip()
        if not event_type or not source:
            return
        if event_type == "RUNTIME_HEALTH_REPORT":
            self._handle_runtime_health_report(event, source, metadata, payload)
            return
        if event_type == "RECOVERY_ASSESSMENT":
            self._handle_recovery_assessment(event, source, metadata, payload)
            return

        event_id = str(metadata.get("event_id", "")).strip()
        if event_id:
            if event_id in self.processed_event_ids:
                return
            self.processed_event_ids.add(event_id)

        if event_type == "TELEMETRY_REPORT":
            self._handle_telemetry(source, metadata, payload)
        elif event_type in {"EXECUTION_ASSESSMENT", "NETWORK_ASSESSMENT"}:
            self._handle_guard_assessment(source, metadata, payload)
        elif event_type == "SECURITY_SERVICE_FAILURE":
            self._handle_service_failure(metadata, payload)
        elif event_type == "CROSS_MONITORING_ALERT":
            self._handle_cross_alert(metadata, payload)
    def _handle_runtime_health_report(
        self,
        event: Dict[str, Any],
        source: str,
        metadata: Dict[str, Any],
        payload: Dict[str, Any],
    ) -> None:
        """Validate health evidence and advance durable staged recovery."""
        if source != self.RUNTIME_HEALTH_SOURCE:
            return
        verify_delivery = getattr(self.event_bus, "verify_delivery", None)
        if not callable(verify_delivery):
            return
        if not verify_delivery(
            event,
            self.RUNTIME_HEALTH_SOURCE,
            "RUNTIME_HEALTH_REPORT",
        ):
            return
        event_id = str(metadata.get("event_id", "")).strip()
        if not event_id or not isinstance(payload.get("healthy"), bool):
            return

        checked_at = str(payload.get("checked_at", "")).strip()
        try:
            parsed_checked_at = datetime.fromisoformat(
                checked_at.replace("Z", "+00:00")
            )
            if parsed_checked_at.tzinfo is None:
                return
            age_seconds = (
                datetime.now(timezone.utc)
                - parsed_checked_at.astimezone(timezone.utc)
            ).total_seconds()
        except (TypeError, ValueError):
            return
        if (
            age_seconds > self.RUNTIME_HEALTH_MAX_AGE_SECONDS
            or age_seconds < -self.RUNTIME_HEALTH_FUTURE_TOLERANCE_SECONDS
        ):
            return

        simulation_value = payload.get(
            "simulation", metadata.get("simulation", False)
        )
        if not isinstance(simulation_value, bool):
            return
        components = payload.get("components")
        unhealthy_components = payload.get("unhealthy_components")
        if not isinstance(components, dict) or not isinstance(
            unhealthy_components, list
        ):
            return

        normalized_components: Dict[str, str] = {}
        for name, status in components.items():
            component_name = str(name).strip()
            component_status = str(status).strip().upper()
            if (
                not component_name
                or component_status not in {"HEALTHY", "UNHEALTHY"}
            ):
                return
            normalized_components[component_name] = component_status

        supplied_unhealthy = {
            str(name).strip()
            for name in unhealthy_components
            if str(name).strip()
        }
        derived_unhealthy = {
            name
            for name, status in normalized_components.items()
            if status == "UNHEALTHY"
        }
        complete = self.RUNTIME_REQUIRED_COMPONENTS.issubset(
            normalized_components
        )
        derived_healthy = complete and not derived_unhealthy
        consistent = (
            supplied_unhealthy == derived_unhealthy
            and payload["healthy"] is derived_healthy
        )
        if not consistent:
            return
        if not verify_runtime_health_proof(
            payload, self.RUNTIME_REQUIRED_COMPONENTS
        ):
            return

        if event_id in self.processed_runtime_health_event_ids:
            return
        self.processed_runtime_health_event_ids.add(event_id)

        simulation = simulation_value
        eligible = bool(complete and derived_healthy and not simulation)
        self.runtime_health_reports_seen += 1
        recovery_episode = None
        if not simulation and self.recovery_episode_store is not None:
            recovery_episode = (
                self.recovery_episode_store.record_health_observation(
                    event_id,
                    parsed_checked_at.timestamp(),
                    eligible,
                )
            )
            if recovery_episode is not None and recovery_episode.get(
                "accepted"
            ):
                self.active_recovery_episode = recovery_episode
                self.runtime_healthy_streak = int(
                    recovery_episode.get("healthy_evidence_count", 0)
                )
            elif recovery_episode is not None:
                self.active_recovery_episode = recovery_episode
                eligible = False
            if (
                recovery_episode is not None
                and recovery_episode.get("accepted")
                and recovery_episode.get("restricted_revoked")
            ):
                self.desired_global_level = 3
                self._emit_shield_command(
                    scope="GLOBAL",
                    user_id="system",
                    level=3,
                    reason="RECOVERY_HEALTH_REGRESSION",
                    risk_score=100.0,
                    source_metadata=metadata,
                    event_id=(
                        "recovery_relock_"
                        f"{recovery_episode.get('episode_id')}_{event_id}"
                    ),
                )
            if (
                recovery_episode is not None
                and recovery_episode.get("accepted")
                and recovery_episode.get("status") == "READY_FOR_RESTRICTED"
                and not recovery_episode.get("restricted_revoked")
            ):
                if int(recovery_episode.get("restricted_applied", 0) or 0) == 0:
                    self._apply_restricted_recovery(recovery_episode, metadata)
                elif self._is_full_integrity_evidence(payload):
                    self._apply_integrity_recovery(recovery_episode, metadata)
        elif eligible:
            self.runtime_healthy_streak += 1
        elif not simulation:
            self.runtime_healthy_streak = 0
        self.last_runtime_health_observation = {
            "event_id": event_id,
            "checked_at": str(payload.get("checked_at", "")).strip(),
            "healthy": derived_healthy,
            "complete": complete,
            "simulation": simulation,
            "eligible_for_recovery": eligible,
            "healthy_streak": self.runtime_healthy_streak,
            "components": normalized_components,
            "unhealthy_components": sorted(derived_unhealthy),
            "recovery_episode": recovery_episode,
        }

    def _apply_restricted_recovery(
        self,
        episode: Dict[str, Any],
        source_metadata: Dict[str, Any],
    ) -> None:
        if self.recovery_episode_store is None:
            return
        if int(episode.get("restricted_applied", 0) or 0) == 1:
            self.desired_global_level = 2
            return
        episode_id = str(episode.get("episode_id", "")).strip()
        if not episode_id or self.desired_global_level != 3:
            return
        existing_pending_id = str(
            episode.get("restricted_event_id", "")
        ).strip()
        if (
            int(episode.get("restricted_pending", 0) or 0) == 1
            and existing_pending_id
        ):
            transition_event_id = existing_pending_id
        else:
            source_event_id = str(
                source_metadata.get("event_id", "")
            ).strip()
            if not source_event_id:
                return
            transition_event_id = (
                f"recovery_restricted_{episode_id}_{source_event_id}"
            )
        prepared = self.recovery_episode_store.prepare_restricted_transition(
            episode_id, transition_event_id
        )
        if not prepared.get("accepted"):
            if prepared.get("reason") == "ALREADY_APPLIED":
                self.active_recovery_episode = prepared
                self.desired_global_level = 2
            return
        delivered = self._emit_shield_command(
            scope="GLOBAL",
            user_id="system",
            level=2,
            reason="RECOVERY_READY_FOR_RESTRICTED",
            risk_score=self.system_risk_score,
            source_metadata=source_metadata,
            event_id=transition_event_id,
        )
        if not delivered:
            return
        transition = self.recovery_episode_store.mark_restricted_applied(
            episode_id, transition_event_id
        )
        if transition.get("accepted") or transition.get("reason") == (
            "ALREADY_APPLIED"
        ):
            self.active_recovery_episode = transition
            self.desired_global_level = 2

    @staticmethod
    def _is_sha256_hex(value: Any) -> bool:
        text = str(value or "").strip().lower()
        return bool(
            len(text) == 64
            and all(character in "0123456789abcdef" for character in text)
        )

    @classmethod
    def _is_full_integrity_evidence(
        cls, payload: Dict[str, Any]
    ) -> bool:
        evidence = payload.get("component_evidence", {})
        if not isinstance(evidence, dict):
            return False
        file_evidence = evidence.get("FileIntegrityMonitor", {})
        memory_evidence = evidence.get("MemoryService", {})
        shield_evidence = evidence.get("ShieldManager", {})
        state_store = (
            shield_evidence.get("state_store", {})
            if isinstance(shield_evidence, dict)
            else {}
        )
        return bool(
            isinstance(file_evidence, dict)
            and file_evidence.get("healthy") is True
            and file_evidence.get("check_type")
            == "SIGNED_BASELINE_AND_ASSET_HASHES"
            and file_evidence.get("monitor_thread_active") is True
            and file_evidence.get("baseline_signature_valid") is True
            and file_evidence.get("baseline_coverage_complete") is True
            and file_evidence.get("protected_assets_match") is True
            and int(file_evidence.get("mismatch_count", -1)) == 0
            and cls._is_sha256_hex(
                file_evidence.get("baseline_manifest_sha256")
            )
            and cls._is_sha256_hex(
                file_evidence.get("base_policy_sha256")
            )
            and cls._is_sha256_hex(
                file_evidence.get("intent_db_sha256")
            )
            and isinstance(memory_evidence, dict)
            and memory_evidence.get("healthy") is True
            and memory_evidence.get("check_type")
            == "MEMORY_TRANSACTION_AND_AUDIT"
            and memory_evidence.get("sqlite_quick_check") is True
            and memory_evidence.get("transaction_write") is True
            and memory_evidence.get("rollback_verified") is True
            and memory_evidence.get("audit_append_verified") is True
            and memory_evidence.get("audit_rollback_verified") is True
            and isinstance(shield_evidence, dict)
            and shield_evidence.get("healthy") is True
            and shield_evidence.get("check_type")
            == "SHIELD_STATE_AND_COMPONENTS"
            and shield_evidence.get("all_shields_healthy") is True
            and isinstance(state_store, dict)
            and state_store.get("healthy") is True
            and state_store.get("check_type")
            == "SQLITE_TRANSACTION_ROLLBACK"
            and state_store.get("quick_check") is True
            and state_store.get("transaction_write") is True
            and state_store.get("rollback_verified") is True
        )

    def _apply_integrity_recovery(
        self,
        episode: Dict[str, Any],
        source_metadata: Dict[str, Any],
    ) -> None:
        if self.recovery_episode_store is None:
            return
        if int(episode.get("integrity_applied", 0) or 0) == 1:
            self.desired_global_level = 1
            return
        episode_id = str(episode.get("episode_id", "")).strip()
        if not episode_id or self.desired_global_level != 2:
            return
        pending_id = str(episode.get("integrity_event_id", "")).strip()
        if int(episode.get("integrity_pending", 0) or 0) == 1 and pending_id:
            transition_event_id = pending_id
        else:
            source_event_id = str(source_metadata.get("event_id", "")).strip()
            if not source_event_id:
                return
            transition_event_id = (
                f"recovery_integrity_{episode_id}_{source_event_id}"
            )
        prepared = self.recovery_episode_store.prepare_integrity_transition(
            episode_id, transition_event_id
        )
        if not prepared.get("accepted"):
            if prepared.get("reason") == "ALREADY_APPLIED":
                self.active_recovery_episode = prepared
                self.desired_global_level = 1
            return
        delivered = self._emit_shield_command(
            scope="GLOBAL",
            user_id="system",
            level=1,
            reason="RECOVERY_FULL_INTEGRITY_VERIFIED",
            risk_score=self.system_risk_score,
            source_metadata=source_metadata,
            event_id=transition_event_id,
        )
        if not delivered:
            return
        transition = self.recovery_episode_store.mark_integrity_applied(
            episode_id, transition_event_id
        )
        if transition.get("accepted") or transition.get("reason") == (
            "ALREADY_APPLIED"
        ):
            self.active_recovery_episode = transition
            self.desired_global_level = 1

    def resume_pending_recovery(self) -> bool:
        """Retry durable pending staged-recovery commands after wiring."""
        if self.recovery_episode_store is None:
            return False
        active = self.recovery_episode_store.get_active_episode()
        if active is None:
            return False
        resumed = False
        retry_metadata = {
            "session_id": "runtime_recovery",
            "correlation_id": active.get("episode_id", ""),
        }
        if (
            active.get("status") == "READY_FOR_RESTRICTED"
            and
            int(active.get("restricted_pending", 0) or 0) == 1
            and int(active.get("restricted_applied", 0) or 0) == 0
        ):
            self._apply_restricted_recovery(active, retry_metadata)
            resumed = True
        refreshed = self.recovery_episode_store.get_active_episode()
        if (
            refreshed
            and int(refreshed.get("integrity_pending", 0) or 0) == 1
            and int(refreshed.get("integrity_applied", 0) or 0) == 0
        ):
            self._apply_integrity_recovery(refreshed, retry_metadata)
            resumed = True
        refreshed = self.recovery_episode_store.get_active_episode()
        if (
            refreshed
            and refreshed.get("status") == "AWAITING_OWNER"
            and int(
                refreshed.get("owner_confirmation_pending", 0) or 0
            )
            == 1
        ):
            self._apply_owner_confirmation(refreshed, retry_metadata)
            resumed = True
        return resumed

    def confirm_owner_recovery(self, reason: str) -> Dict[str, Any]:
        normalized_reason = str(reason or "").strip()
        if len(normalized_reason) < 8:
            raise ValueError(
                "Owner confirmation reason must contain at least 8 characters."
            )
        if self.recovery_episode_store is None:
            raise RuntimeError("Recovery episode store is unavailable.")
        active = self.recovery_episode_store.get_active_episode()
        if (
            active is None
            or active.get("status") != "AWAITING_OWNER"
            or int(active.get("integrity_applied", 0) or 0) != 1
            or self.desired_global_level != 1
        ):
            raise ValueError(
                "Recovery is not awaiting an authenticated owner confirmation."
            )
        event_id = (
            f"owner_recovery_{active['episode_id']}_{time.time_ns()}"
        )
        reason_hash = hashlib.sha256(
            normalized_reason.encode("utf-8")
        ).hexdigest()
        prepared = self.recovery_episode_store.prepare_owner_confirmation(
            active["episode_id"],
            event_id,
            reason_hash,
            len(normalized_reason),
        )
        if not prepared.get("accepted"):
            raise RuntimeError(
                f"Owner confirmation was not prepared: {prepared.get('reason')}"
            )
        if not self._apply_owner_confirmation(prepared, {}):
            raise RuntimeError(
                "Owner confirmation could not be durably applied."
            )
        return {
            "ok": True,
            "episode_id": active["episode_id"],
            "status": "RECOVERED",
            "shield_level": 0,
        }

    def _apply_owner_confirmation(
        self,
        episode: Dict[str, Any],
        source_metadata: Dict[str, Any],
    ) -> bool:
        if self.recovery_episode_store is None:
            return False
        episode_id = str(episode.get("episode_id", "")).strip()
        event_id = str(
            episode.get("owner_confirmation_event_id", "")
        ).strip()
        reason_hash = str(episode.get("owner_reason_sha256", "")).strip()
        reason_length = int(episode.get("owner_reason_length", 0) or 0)
        if (
            not episode_id
            or not event_id
            or episode.get("status") != "AWAITING_OWNER"
            or int(episode.get("owner_confirmation_pending", 0) or 0) != 1
            or int(episode.get("integrity_applied", 0) or 0) != 1
        ):
            return False
        audit_event = {
            "metadata": {
                "event_id": f"owner_confirmation_audit_{event_id}",
                "event_type": "OWNER_RECOVERY_CONFIRMATION",
                "source_service": "CentralDecisionService",
                "timestamp": time.strftime(
                    "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
                ),
                "user_id": "personal_owner",
                "actor_id": "personal_owner",
                "session_id": "owner_recovery",
                "correlation_id": episode_id,
            },
            "payload": {
                "episode_id": episode_id,
                "reason_sha256": reason_hash,
                "reason_length": reason_length,
                "requested_level": 0,
            },
        }
        audit_delivered = (
            self.owner_recovery_publisher.publish(
                audit_event, require_subscriber=True
            )
            if self.owner_recovery_publisher is not None
            else self.event_bus.publish(
                audit_event, require_subscriber=True
            )
        )
        if not audit_delivered:
            return False
        if not self._emit_shield_command(
            scope="GLOBAL",
            user_id="system",
            level=0,
            reason="OWNER_CONFIRMED_RECOVERY",
            risk_score=0.0,
            source_metadata=source_metadata,
            event_id=f"owner_confirmation_shield_{event_id}",
        ):
            return False

        for u_id in list(self.user_risk_scores.keys()):
            self._emit_shield_command(
                scope="USER",
                user_id=u_id,
                level=0,
                reason="OWNER_CONFIRMED_RECOVERY",
                risk_score=0.0,
                source_metadata=source_metadata
            )

        transition = self.recovery_episode_store.mark_owner_confirmed(
            episode_id, event_id
        )
        if not transition.get("accepted"):
            return False
        self.active_recovery_episode = None

        self.system_risk_score = 0.0
        self.desired_global_level = 0
        self.runtime_healthy_streak = 0
        self.system_safe_cycles = 0
        self.system_healthy_services.clear()

        for mapping in (
            self.user_risk_scores,
            self.user_risk_updated_at,
            self.desired_user_levels,
            self.user_recent_scores,
            self.user_safe_streaks,
        ):
            mapping.clear()

        self.global_risk_score = 0.0
        self.threat_trend = "STABLE"

        self._emit_policy_command(
            "system",
            source_metadata,
            [
                {
                    "target": "PolicyService",
                    "action": "RESET_NORMAL_POLICY",
                }
            ],
            "GLOBAL",
        )

        return True

    def _handle_recovery_assessment(
        self,
        event: Dict[str, Any],
        source: str,
        metadata: Dict[str, Any],
        payload: Dict[str, Any],
    ) -> None:
        if source != "RecoveryService":
            return
        verify_delivery = getattr(self.event_bus, "verify_delivery", None)
        if not callable(verify_delivery) or not verify_delivery(
            event, "RecoveryService", "RECOVERY_ASSESSMENT"
        ):
            return
        event_id = str(metadata.get("event_id", "")).strip()
        if not event_id or event_id in self.processed_recovery_event_ids:
            return
        if (
            payload.get("event_bus_recovered") is not True
            or payload.get("shield_unchanged") is not True
        ):
            return
        simulation = payload.get(
            "simulation", metadata.get("simulation", False)
        )
        if not isinstance(simulation, bool) or simulation:
            return
        if self.recovery_episode_store is None:
            return
        incident_id = str(payload.get("incident_id", "")).strip()
        failure_reason = (
            str(payload.get("failure_reason", "")).strip()
            or "EVENT_BUS_UNHEALTHY"
        )
        active = self.recovery_episode_store.get_active_episode()
        if incident_id and (
            active is None
            or str(active.get("trigger_event_id", "")) != incident_id
        ):
            active = self.recovery_episode_store.start_episode(
                incident_id,
                failure_reason,
            )

            # EventBus failure là sự cố control-plane cấp hệ thống.
            self.system_risk_score = 100.0
            self.global_risk_score = max(
                self.global_risk_score,
                100.0,
            )
            self.desired_global_level = 3
            self.threat_trend = "CRITICAL"
            self.active_recovery_episode = active

            # ShieldManager đã fail-close trực tiếp trước khi EventBus
            # được recovery. Central phát command này để đồng bộ
            # decision/audit state sau khi coordination quay trở lại.
            self._emit_shield_command(
                scope="GLOBAL",
                user_id="system",
                level=3,
                reason="EVENT_BUS_FAILURE_SYNC",
                risk_score=100.0,
                source_metadata=metadata,
            )

            # Control-plane vừa gặp sự cố nên Policy phải giữ EMERGENCY
            # cho đến khi staged recovery + owner confirmation hoàn tất.
            self._orchestrate_policies(
                "SERVICE_FAILURE",
                "system",
                metadata,
                scope="GLOBAL",
            )
        if active is None:
            return
        result = self.recovery_episode_store.mark_coordination_recovered(
            event_id
        )
        if result is not None and result.get("accepted"):
            self.processed_recovery_event_ids.add(event_id)
            self.active_recovery_episode = result

    def _touch_user(self, user_id: str) -> None:
        self.user_risk_updated_at[user_id] = time.monotonic()

    def _handle_telemetry(self, source, metadata, payload) -> None:
        user_id = str(metadata.get("user_id", "unknown_user"))
        risk = self._safe_score(payload.get("risk_score"), 30.0)
        indicator = str(payload.get("security_indicator", "UNKNOWN")).upper()

        # Formula 3.5: smoothed user-scoped risk update (strictly isolated from System Risk).
        self._update_user_risk(user_id, source, risk)
        new_risk = self.user_risk_scores.get(user_id, 0.0)

        self._track_system_health(source, risk < 25.0, metadata)
        self._track_safe_event(user_id, risk < 25.0, metadata)
        self._refresh_state(user_id, metadata)

        if new_risk >= 60.0 or indicator == "CRITICAL_INJECTION_ALERT":
            self._orchestrate_policies(indicator, user_id, metadata, scope="USER")


    def _handle_guard_assessment(self, source, metadata, payload) -> None:
        user_id = str(metadata.get("user_id", "unknown_user"))
        raw_risk = self._safe_score(payload.get("calculated_risk_score"), 50.0)
        verdict = str(payload.get("final_verdict", payload.get("policy_verdict", "DENY"))).upper()
        previous = self.user_risk_scores.get(user_id, 0.0)

        # Guard assessment rule (Table 3.1): DENY/QUARANTINE or high risk escalates via max;
        # ALLOW with low risk decays User Risk by 28% before safe-streak decay.
        if verdict in {"DENY", "QUARANTINE"}:
            new_risk = max(previous, raw_risk)
        elif verdict == "REQUEST_APPROVAL" or raw_risk > 50.0:
            new_risk = max(previous, raw_risk)
        else:
            new_risk = round(previous * 0.72, 2)

        self.user_risk_scores[user_id] = new_risk
        self._touch_user(user_id)
        self.user_recent_scores[user_id].append(new_risk)

        self._track_safe_event(user_id, verdict == "ALLOW" and raw_risk < 35.0, metadata)
        self._track_system_health(source, verdict == "ALLOW" and raw_risk < 35.0, metadata)
        self._refresh_state(user_id, metadata)

        if verdict in {"DENY", "QUARANTINE"} or new_risk >= 60.0:
            indicator = "NETWORK_VIOLATION" if source == "NetworkGuardService" else "EXECUTION_VIOLATION"
            self._orchestrate_policies(indicator, user_id, metadata, scope="USER")


    def _handle_cross_alert(self, metadata, payload) -> None:
        user_id = str(metadata.get("user_id", "unknown_user")).strip()
        alert_type = str(payload.get("alert_type", "UNKNOWN")).strip().upper()
        severity = str(payload.get("severity", "HIGH")).upper()

        risk = {
            "LOW": 40.0,
            "MEDIUM": 60.0,
            "HIGH": 85.0,
            "CRITICAL": 100.0,
        }.get(severity, 85.0)

        # Service / protected-asset integrity incidents belong to SYSTEM/GLOBAL
        # risk. They must never create a pseudo-user risk entry such as
        # user_risk_scores["system"].
        system_scoped = (
            user_id.lower() == "system"
            or alert_type == "SERVICE_INTEGRITY_COMPROMISED"
        )

        if system_scoped:
            previous_level = self.desired_global_level

            self.system_risk_score = max(self.system_risk_score, risk)
            if self.system_risk_score > 75.0:
                self.threat_trend = "CRITICAL"
            elif self.system_risk_score > 50.0:
                self.threat_trend = "RISING"
            self.desired_global_level = self.SHIELDS.index(
                self._shield_for_score(self.system_risk_score)
            )
            self.global_risk_score = max(
                self.system_risk_score,
                max(self.user_risk_scores.values(), default=0.0),
            )

            if self.desired_global_level != previous_level:
                self._emit_shield_command(
                    scope="GLOBAL",
                    user_id="system",
                    level=self.desired_global_level,
                    reason="CROSS_MONITORING_SYSTEM_RISK",
                    risk_score=self.system_risk_score,
                    source_metadata=metadata,
                )

            self._orchestrate_policies(
                "CROSS_MONITORING_VIOLATION",
                "system",
                metadata,
                scope="GLOBAL",
            )
            return

        # Actor/session-scoped Cross Alert.
        self.user_risk_scores[user_id] = max(
            self.user_risk_scores.get(user_id, 0.0),
            risk,
        )
        self._touch_user(user_id)
        self.user_recent_scores[user_id].append(
            self.user_risk_scores[user_id]
        )
        self.user_safe_streaks[user_id] = 0
        self._refresh_state(user_id, metadata)
        self._orchestrate_policies(
            "CROSS_MONITORING_VIOLATION",
            user_id,
            metadata,
            scope="USER",
        )

    def _handle_service_failure(self, metadata, payload) -> None:
        # A new incident must never inherit the previous incident's health
        # observation. The next authenticated Runtime Health report will bind
        # fresh evidence to the newly created recovery episode.
        self.last_runtime_health_observation = {}
        self.system_risk_score = 100.0
        self.threat_trend = "CRITICAL"
        self.system_safe_cycles = 0
        self.system_healthy_services.clear()
        self.desired_global_level = 3
        self.global_risk_score = max(
            self.system_risk_score,
            max(self.user_risk_scores.values(), default=0.0),
        )
        self._emit_shield_command(
            scope="GLOBAL",
            user_id="system",
            level=3,
            reason="SERVICE_FAILURE",
            risk_score=self.system_risk_score,
            source_metadata=metadata,
        )
        self._orchestrate_policies(
            "SERVICE_FAILURE", "system", metadata, scope="GLOBAL"
        )
        if self.recovery_episode_store is not None:
            self.active_recovery_episode = (
                self.recovery_episode_store.start_episode(
                str(metadata.get("event_id", "")).strip(),
                str(
                    payload.get("failure_type", "SECURITY_SERVICE_FAILURE")
                ).strip()
                or "SECURITY_SERVICE_FAILURE",
                )
            )

    def _update_user_risk(
        self, user_id: str, source: str, reported_risk: float
    ) -> None:
        previous = self.user_risk_scores.get(user_id, 0.0)
        weight = self.service_weights.get(source, 0.20)
        weighted = reported_risk * weight * 4.0
        self.user_risk_scores[user_id] = min(
            round(previous * 0.60 + weighted * 0.40, 2), 100.0
        )
        self._touch_user(user_id)
        self.user_recent_scores[user_id].append(self.user_risk_scores[user_id])

    def _expire_stale_risk(self) -> None:
        now = time.monotonic()
        expired = [
            user_id
            for user_id, updated in self.user_risk_updated_at.items()
            if now - updated > self.risk_ttl_seconds
        ]
        for user_id in expired:
            self.user_risk_scores.pop(user_id, None)
            self.user_risk_updated_at.pop(user_id, None)
            self.desired_user_levels.pop(user_id, None)
            self.user_recent_scores.pop(user_id, None)
            self.user_safe_streaks.pop(user_id, None)

    def _refresh_state(
        self,
        focus_user_id: str,
        source_metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        self._expire_stale_risk()
        user_score = self.user_risk_scores.get(focus_user_id, 0.0)
        previous_level = self.desired_user_levels.get(focus_user_id, 0)
        current_level = self.SHIELDS.index(
            self._shield_for_score(user_score)
        )
        self.desired_user_levels[focus_user_id] = current_level
        if current_level != previous_level:
            self._emit_shield_command(
                scope="USER",
                user_id=focus_user_id,
                level=current_level,
                reason="USER_RISK_CHANGED",
                risk_score=user_score,
                source_metadata=source_metadata or {},
            )
        self.global_risk_score = max(
            self.system_risk_score,
            max(self.user_risk_scores.values(), default=0.0),
        )
        scores = self.user_recent_scores[focus_user_id]
        difference = scores[-1] - scores[-2] if len(scores) >= 2 else 0.0
        if self.system_risk_score > 75.0:
            self.threat_trend = "CRITICAL"
        elif difference > 5.0:
            self.threat_trend = "RISING"
        elif difference < -5.0:
            self.threat_trend = "DROPPING"
        else:
            self.threat_trend = "STABLE"

    def _track_safe_event(
        self, user_id: str, is_safe: bool, source_metadata: Dict[str, Any]
    ) -> None:
        if not is_safe:
            self.user_safe_streaks[user_id] = 0
            return
        self.user_safe_streaks[user_id] += 1
        # Risk decays only after consecutive safe observations.
        self.user_risk_scores[user_id] = round(
            self.user_risk_scores.get(user_id, 0.0) * 0.82, 2
        )
        streak = self.user_safe_streaks[user_id]
        if streak == self.strict_cooldown_events:
            self._emit_policy_command(
                user_id,
                source_metadata,
                [{"target": "PolicyService", "action": "ENFORCE_STRICT_RULES"}],
                "USER",
            )
        elif streak == self.normal_cooldown_events:
            self._emit_policy_command(
                user_id,
                source_metadata,
                [{"target": "PolicyService", "action": "RESET_NORMAL_POLICY"}],
                "USER",
            )

    def _track_system_health(
        self,
        source: str,
        is_healthy: bool,
        source_metadata: Dict[str, Any],
    ) -> None:
        if self.system_risk_score <= 0.0:
            return
        # Legacy telemetry can no longer de-escalate a global lockdown.
        # Only the authenticated Recovery Episode introduced in Step 2 may
        # move the system away from Shield 3. Clear partial legacy evidence so
        # it cannot be reused immediately after a later state transition.
        if self.desired_global_level >= 3:
            self.system_safe_cycles = 0
            self.system_healthy_services.clear()
            return
        if not is_healthy:
            self.system_safe_cycles = 0
            self.system_healthy_services.clear()
            return
        required = {
            "PerceptionService",
            "ExecutionGuardService",
            "NetworkGuardService",
        }
        if source in required:
            self.system_healthy_services.add(source)
        if not required.issubset(self.system_healthy_services):
            return
        self.system_healthy_services.clear()
        # Legacy safe cycles remain observable for compatibility, but they
        # have no authority to change System Risk, policy or Global Shield.
        self.system_safe_cycles += 1

    def _emit_shield_command(
        self,
        scope: str,
        user_id: str,
        level: int,
        reason: str,
        risk_score: float,
        source_metadata: Dict[str, Any],
        event_id: Optional[str] = None,
    ) -> bool:
        metadata = {
            "event_id": event_id or f"shield_command_{time.time_ns()}",
            "event_type": "SHIELD_COMMAND",
            "source_service": "CentralDecisionService",
            "timestamp": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
            ),
            "user_id": user_id,
        }
        for key in ("session_id", "correlation_id"):
            if source_metadata.get(key):
                metadata[key] = source_metadata[key]
        event = (
            {
                "metadata": metadata,
                "payload": {
                    "scope": str(scope).upper(),
                    "requested_level": int(level),
                    "reason": str(reason),
                    "risk_score": self._safe_score(risk_score),
                },
            }
        )
        if self.shield_publisher is not None:
            return bool(self.shield_publisher.publish(
                event, require_subscriber=True
            ))
        return bool(self.event_bus.publish(event))
    def _orchestrate_policies(
        self,
        indicator: str,
        user_id: str,
        source_metadata: Dict[str, Any],
        scope: str,
    ) -> None:
        actions = []
        desired_level = self.get_desired_level(user_id)
        if indicator == "CRITICAL_INJECTION_ALERT" or desired_level == 2:
            actions.extend(
                [
                    {"target": "PerceptionService", "action": "LIMIT_OUTPUT_FREEDOM"},
                    {"target": "PolicyService", "action": "ENFORCE_STRICT_RULES"},
                ]
            )
        if indicator in {
            "EXECUTION_VIOLATION",
            "NETWORK_VIOLATION",
            "SERVICE_FAILURE",
            "CROSS_MONITORING_VIOLATION",
        } or desired_level == 3:
            actions.extend(
                [
                    {"target": "PolicyService", "action": "SWITCH_TO_EMERGENCY_POLICY"},
                    {"target": "OverseerService", "action": "REQUEST_HUMAN_INTERVENTION"},
                ]
            )
        self._emit_policy_command(user_id, source_metadata, actions, scope)

    def _emit_policy_command(
        self,
        user_id: str,
        source_metadata: Dict[str, Any],
        actions: list,
        scope: str,
    ) -> None:
        if not actions:
            return
        deduplicated = []
        for action in actions:
            if action not in deduplicated:
                deduplicated.append(action)
        signature = repr(deduplicated)
        command_key = f"{scope}:{user_id}"
        if self.last_policy_command.get(command_key) == signature:
            return
        self.last_policy_command[command_key] = signature
        metadata = {
            "event_id": f"decision_{time.time_ns()}",
            "event_type": "POLICY_COMMAND",
            "source_service": "CentralDecisionService",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "user_id": user_id,
        }
        for key in ("session_id", "correlation_id"):
            if source_metadata.get(key):
                metadata[key] = source_metadata[key]
        event = (
            {
                "metadata": metadata,
                "payload": {
                    "global_risk_score": self.global_risk_score,
                    "system_risk_score": self.system_risk_score,
                    "user_risk_score": self.user_risk_scores.get(user_id, 0.0),
                    "threat_trend": self.threat_trend,
                    "desired_shield_level": self.get_desired_level(user_id),
                    "policy_scope": scope,
                    "triggered_actions": deduplicated,
                },
            }
        )
        if self.policy_publisher is not None:
            self.policy_publisher.publish(
                event, require_subscriber=True
            )
        else:
            self.event_bus.publish(event)

    def reset(self) -> None:
        self.global_risk_score = 0.0
        self.system_risk_score = 0.0
        self.threat_trend = "STABLE"
        self.desired_global_level = 0
        self.user_risk_scores.clear()
        self.user_risk_updated_at.clear()
        self.desired_user_levels.clear()
        self.user_recent_scores.clear()
        self.user_safe_streaks.clear()
        self.system_safe_cycles = 0
        self.system_healthy_services.clear()
        self.processed_event_ids.clear()
        self.processed_runtime_health_event_ids.clear()
        self.processed_recovery_event_ids.clear()
        self.runtime_health_reports_seen = 0
        self.runtime_healthy_streak = 0
        self.last_runtime_health_observation = {}
        self.last_policy_command.clear()
        self.active_recovery_episode = None
        self._hydrate_recovery_state()
