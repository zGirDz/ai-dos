from __future__ import annotations

import threading
import time
from typing import Any, Dict, Optional

# Module này cung cấp một lớp EventBusWatchdog để giám sát trạng thái của Event Bus 
# và thực hiện các hành động khi phát hiện sự cố. 
# Nó sử dụng threading để chạy kiểm tra sức khỏe định kỳ và có thể thực hiện các biện pháp khôi phục nếu cần thiết.
class EventBusWatchdog:
    """Out-of-band Event Bus monitor with direct fail-closed escalation."""

    def __init__(
        self,
        event_bus,
        shield_manager,
        recovery_service: Optional[Any] = None,
        interval_seconds: float = 2.0,
    ):
        self.event_bus = event_bus
        self.shield_manager = shield_manager
        self.recovery_service = recovery_service
        self.interval_seconds = max(float(interval_seconds), 0.1)
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def check_once(self) -> Dict[str, Any]:
        try:
            healthy = bool(self.event_bus.health_check())
        except Exception:
            healthy = False

        if healthy:
            self.shield_manager.state_store.set_metadata(
                "event_bus_status", "BUS_UP"
            )
            return {
                "healthy": True,
                "action": "NONE",
            }

        # Mỗi lần EventBus thật sự bị phát hiện unhealthy phải có
        # một incident ID riêng để Central và Recovery cùng tham chiếu.
        incident_id = f"event_bus_failure_{time.time_ns()}"

        # Fail-close trước. Recovery không được quyết định việc có lockdown hay không.
        self.shield_manager.force_lockdown(
            "EVENT_BUS_WATCHDOG_FAILURE"
        )

        recovery_result = None
        if self.recovery_service is not None:
            recovery_result = self.recovery_service.attempt_recovery(
                incident_id=incident_id,
                failure_reason="EVENT_BUS_UNHEALTHY",
            )

        return {
            "healthy": False,
            "action": "GLOBAL_LOCKDOWN",
            "incident_id": incident_id,
            "recovery": recovery_result,
        }

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run,
            name="EventBusWatchdog",
            daemon=True,
        )
        self._thread.start()

    def _run(self) -> None:
        while not self._stop_event.wait(self.interval_seconds):
            self.check_once()

    def stop(self, timeout: float = 3.0) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=max(float(timeout), 0.0))
