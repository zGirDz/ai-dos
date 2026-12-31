import threading
from typing import Any, Dict, Optional


class ShieldHealthMonitor:
    """Direct health check that does not rely on Event Bus delivery."""

    def __init__(self, shield_manager, interval_seconds: float = 2.0):
        self.shield_manager = shield_manager
        self.interval_seconds = max(float(interval_seconds), 0.1)
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def check_once(self) -> Dict[str, Any]:
        healthy = bool(self.shield_manager.health_check())
        if not healthy:
            self.shield_manager.force_lockdown("SHIELD_LAYER_UNHEALTHY")
        return {
            "healthy": healthy,
            "effective_fallback_level": 0 if healthy else 3,
        }

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run,
            name="ShieldHealthMonitor",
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
