from __future__ import annotations

import threading
import time
from typing import Any, Callable, Dict, Mapping, Optional

from services.monitoring.runtime_health_proof import (
    build_runtime_health_proof,
)


class RuntimeHealthMonitor:
    """Active runtime probes with direct fail-close escalation."""

    REQUIRED_PROOF_COMPONENTS = frozenset(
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

    def __init__(
        self,
        event_bus,
        shield_manager,
        probes: Mapping[str, Callable[[], Any]],
        recovery_service: Optional[Any] = None,
        interval_seconds: float = 5.0,
    ) -> None:
        self.event_bus = event_bus
        self.health_publisher = (
            event_bus.create_publisher(
                "RuntimeHealthMonitor", {"RUNTIME_HEALTH_REPORT"}
            )
            if hasattr(event_bus, "create_publisher")
            else None
        )
        self.shield_manager = shield_manager
        self.recovery_service = recovery_service
        self.probes = dict(probes)
        if not self.probes:
            raise ValueError("RuntimeHealthMonitor requires at least one probe")
        if not all(callable(probe) for probe in self.probes.values()):
            raise TypeError("Every runtime health probe must be callable")
        missing = self.REQUIRED_PROOF_COMPONENTS.difference(self.probes)
        if missing:
            raise ValueError(
                "Missing required runtime health probes: "
                + ", ".join(sorted(missing))
            )
        self.interval_seconds = max(float(interval_seconds), 1.0)
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._last_status: Dict[str, bool] = {}
        self._active_incident_ids: Dict[str, str] = {}
        self._lock = threading.RLock()
        # BUG-06 fix: theo dõi kết quả thực của check_once(); thread alive != probe đang đúng
        self._last_check_ok: bool = False

    @staticmethod
    def _timestamp() -> str:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    def check_once(self) -> Dict[str, Any]:
        component_status: Dict[str, bool] = {}
        component_evidence: Dict[str, Dict[str, Any]] = {}
        for component, probe in self.probes.items():
            try:
                probe_result = probe()
                if component in self.REQUIRED_PROOF_COMPONENTS:
                    if not isinstance(probe_result, dict):
                        raise ValueError(
                            f"{component} must provide structured "
                            "health evidence"
                        )
                    if not isinstance(probe_result.get("healthy"), bool):
                        raise ValueError(
                            f"{component} health evidence requires "
                            "healthy bool"
                        )
                    if not str(
                        probe_result.get("check_type", "")
                    ).strip():
                        raise ValueError(
                            f"{component} health evidence requires "
                            "check_type"
                        )
                    component_status[component] = probe_result["healthy"]
                    component_evidence[component] = dict(probe_result)
                elif isinstance(probe_result, dict):
                    if not isinstance(probe_result.get("healthy"), bool):
                        raise ValueError(
                            "Structured health evidence requires healthy bool"
                        )
                    component_status[component] = probe_result["healthy"]
                    component_evidence[component] = dict(probe_result)
                else:
                    healthy = bool(probe_result)
                    component_status[component] = healthy
                    component_evidence[component] = {
                        "healthy": healthy,
                        "check_type": "BOOLEAN_PROBE",
                    }
            except Exception:
                component_status[component] = False
                component_evidence[component] = {
                    "healthy": False,
                    "check_type": "PROBE_EXCEPTION",
                }

        unhealthy = sorted(
            name for name, healthy in component_status.items() if not healthy
        )
        with self._lock:
            for component in unhealthy:
                self._active_incident_ids.setdefault(
                    component,
                    f"runtime_failure_{component}_{time.time_ns()}",
                )
            incident_ids = {
                component: self._active_incident_ids[component]
                for component in unhealthy
            }
        result = {
            "healthy": not unhealthy,
            "components": {
                name: "HEALTHY" if healthy else "UNHEALTHY"
                for name, healthy in component_status.items()
            },
            "unhealthy_components": unhealthy,
            "checked_at": self._timestamp(),
            "component_evidence": component_evidence,
        }
        result["health_proof"] = build_runtime_health_proof(
            result["components"],
            result["unhealthy_components"],
            result["checked_at"],
            self.REQUIRED_PROOF_COMPONENTS,
            result["component_evidence"],
        )

        recovery = None
        if unhealthy:
            self.shield_manager.force_lockdown(
                "RUNTIME_COMPONENT_UNHEALTHY"
            )
            if (
                self.recovery_service is not None
                and "EventBus" in unhealthy
            ):
                recovery = self.recovery_service.attempt_recovery(
                    incident_id=incident_ids["EventBus"],
                    failure_reason="RUNTIME_COMPONENT_UNHEALTHY:EventBus",
                )
            result["action"] = "GLOBAL_LOCKDOWN"
            result["recovery"] = recovery
        else:
            result["action"] = "NONE"

        report_event = {
                "metadata": {
                    "event_id": f"runtime_health_{time.time_ns()}",
                    "event_type": "RUNTIME_HEALTH_REPORT",
                    "source_service": "RuntimeHealthMonitor",
                    "timestamp": result["checked_at"],
                    "user_id": "system",
                    "actor_id": "runtime_sensor:health",
                    "source_type": "RUNTIME_SENSOR",
                    "session_id": "runtime_health",
                },
                "payload": dict(result),
            }
        report_published = (
            self.health_publisher.publish(
                report_event, require_subscriber=True
            )
            if self.health_publisher is not None
            else self.event_bus.publish(
                report_event, require_subscriber=True
            )
        )

        if unhealthy:
            for component in unhealthy:
                if self._last_status.get(component) is False:
                    continue
                failure_published = self.event_bus.publish(
                    {
                        "metadata": {
                            "event_id": incident_ids[component],
                            "event_type": "SECURITY_SERVICE_FAILURE",
                            "source_service": "RuntimeHealthMonitor",
                            "timestamp": result["checked_at"],
                            "user_id": "system",
                            "actor_id": "runtime_sensor:health",
                            "source_type": "RUNTIME_SENSOR",
                            "session_id": "runtime_health",
                        },
                        "payload": {
                            "failure_type": (
                                "RUNTIME_COMPONENT_UNHEALTHY"
                            ),
                            "failed_component": component,
                            "detector_service": "RuntimeHealthMonitor",
                            "risk_score": 100.0,
                            "simulation": False,
                        },
                    },
                    require_subscriber=True,
                )
                if not failure_published:
                    report_published = False

        with self._lock:
            self._last_status = dict(component_status)
            for component, healthy in component_status.items():
                if healthy:
                    self._active_incident_ids.pop(component, None)

        if not report_published:
            self.shield_manager.force_lockdown(
                "RUNTIME_HEALTH_AUDIT_FAILURE"
            )
            raise RuntimeError(
                "Runtime health audit failed; system locked down."
            )
        # BUG-06 fix: đánh dấu probe thành công chỉ khi toàn bộ publish OK
        self._last_check_ok = True
        return result

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run,
            name="RuntimeHealthMonitor",
            daemon=True,
        )
        self._thread.start()

    def simulate_component_failure(
        self,
        component: str,
        actor_id: str,
        session_id: str,
        correlation_id: str,
    ) -> Dict[str, Any]:
        component_name = str(component or "").strip()
        if component_name not in self.probes:
            raise ValueError("Component is not registered for health checks")
        checked_at = self._timestamp()
        result = {
            "healthy": False,
            "components": {component_name: "UNHEALTHY"},
            "unhealthy_components": [component_name],
            "checked_at": checked_at,
            "action": "GLOBAL_LOCKDOWN",
            "simulation": True,
            "component_evidence": {
                component_name: {
                    "healthy": False,
                    "check_type": "SIMULATED_COMPONENT_FAILURE",
                }
            },
        }
        result["health_proof"] = build_runtime_health_proof(
            result["components"],
            result["unhealthy_components"],
            result["checked_at"],
            self.REQUIRED_PROOF_COMPONENTS,
            result["component_evidence"],
        )
        self.shield_manager.force_lockdown(
            "SIMULATED_RUNTIME_COMPONENT_UNHEALTHY"
        )
        metadata = {
            "timestamp": checked_at,
            "user_id": str(actor_id),
            "actor_id": str(actor_id),
            "source_type": "RUNTIME_SENSOR",
            "session_id": str(session_id),
            "correlation_id": str(correlation_id),
        }
        report_event = {
                "metadata": {
                    **metadata,
                    "event_id": f"runtime_simulation_{time.time_ns()}",
                    "event_type": "RUNTIME_HEALTH_REPORT",
                    "source_service": "RuntimeHealthMonitor",
                },
                "payload": dict(result),
            }
        report_published = (
            self.health_publisher.publish(
                report_event, require_subscriber=True
            )
            if self.health_publisher is not None
            else self.event_bus.publish(
                report_event, require_subscriber=True
            )
        )
        failure_published = self.event_bus.publish(
            {
                "metadata": {
                    **metadata,
                    "event_id": (
                        f"runtime_simulated_failure_{time.time_ns()}"
                    ),
                    "event_type": "SECURITY_SERVICE_FAILURE",
                    "source_service": "RuntimeHealthMonitor",
                },
                "payload": {
                    "failure_type": "RUNTIME_COMPONENT_UNHEALTHY",
                    "failed_component": component_name,
                    "detector_service": "RuntimeHealthMonitor",
                    "risk_score": 100.0,
                    "simulation": True,
                },
            },
            require_subscriber=True,
        )
        if not report_published or not failure_published:
            raise RuntimeError(
                "Cannot audit simulated runtime component failure."
            )
        return result

    def _run(self) -> None:
        while not self._stop_event.wait(self.interval_seconds):
            try:
                self.check_once()
            except Exception:
                # BUG-06 fix: đánh dấu probe thất bại kể cả khi thread vẫn alive
                self._last_check_ok = False
                self.shield_manager.force_lockdown(
                    "RUNTIME_HEALTH_MONITOR_FAILURE"
                )

    def stop(self, timeout: float = 3.0) -> None:
        self._stop_event.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=max(float(timeout), 0.0))

    def health_check(self) -> bool:
        thread = self._thread
        # BUG-06 fix: cần cả thread alive VÀ probe gần nhất thành công
        return bool(
            thread is not None
            and thread.is_alive()
            and not self._stop_event.is_set()
            and self._last_check_ok
        )
