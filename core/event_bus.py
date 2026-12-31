from __future__ import annotations

import secrets
import threading
import time
from collections import defaultdict
from copy import deepcopy
from dataclasses import dataclass
from typing import Callable, DefaultDict, Dict, FrozenSet, List


@dataclass(frozen=True)
class EventPublisher:
    _bus: "EventBus"
    service_name: str
    allowed_event_types: FrozenSet[str]
    _token: str

    def publish(self, event: Dict, require_subscriber: bool = False) -> bool:
        if not isinstance(event, dict):
            raise TypeError("event must be a dictionary")
        outgoing = deepcopy(event)
        metadata = outgoing.setdefault("metadata", {})
        metadata["source_service"] = self.service_name
        metadata["_publisher_token"] = self._token
        return self._bus.publish(
            outgoing, require_subscriber=require_subscriber
        )


class EventBus:
    """Synchronous capability-aware Event Bus with end-to-end probes."""

    REQUIRED_SUBSCRIBER_EVENTS = {
        "SHIELD_COMMAND",
        "SHIELD_STATE_CHANGED",
        "POLICY_COMMAND",
        "SECURITY_SERVICE_FAILURE",
    }
    AUTHENTICATED_PUBLISHER_EVENTS = {
        "SHIELD_COMMAND",
        "SHIELD_STATE_CHANGED",
        "POLICY_COMMAND",
        "RUNTIME_HEALTH_REPORT",
        "RECOVERY_ASSESSMENT",
        "OWNER_RECOVERY_CONFIRMATION",
        "CHAT_CONTAINMENT_ASSESSMENT",
        "EMERGENCY_RESET_REQUESTED",
    }

    def __init__(self) -> None:
        self._listeners: DefaultDict[
            str, List[Callable[[dict], None]]
        ] = defaultdict(list)
        self._lock = threading.RLock()
        self._forced_unhealthy = threading.Event()
        self._last_successful_publish = 0.0
        self._publisher_tokens: Dict[str, tuple[str, FrozenSet[str]]] = {}
        self._verified_deliveries = set()
        self._failure_handlers: List[Callable[[str], None]] = []

    @staticmethod
    def _normalize_event_type(event_type: object) -> str:
        normalized = str(event_type or "UNKNOWN_EVENT").strip().upper()
        return normalized or "UNKNOWN_EVENT"

    def create_publisher(
        self, service_name: str, allowed_event_types
    ) -> EventPublisher:
        normalized_service = str(service_name or "").strip()
        if not normalized_service:
            raise ValueError("service_name is required")
        allowed = frozenset(
            self._normalize_event_type(item) for item in allowed_event_types
        )
        if not allowed:
            raise ValueError("allowed_event_types cannot be empty")
        token = secrets.token_urlsafe(32)
        with self._lock:
            self._publisher_tokens[token] = (normalized_service, allowed)
        return EventPublisher(self, normalized_service, allowed, token)

    def subscribe(
        self, event_type: str, listener_func: Callable[[dict], None]
    ) -> None:
        if not callable(listener_func):
            raise TypeError("listener_func must be callable")
        normalized_type = self._normalize_event_type(event_type)
        with self._lock:
            if listener_func not in self._listeners[normalized_type]:
                self._listeners[normalized_type].append(listener_func)

    def unsubscribe(
        self, event_type: str, listener_func: Callable[[dict], None]
    ) -> None:
        normalized_type = self._normalize_event_type(event_type)
        with self._lock:
            listeners = self._listeners.get(normalized_type, [])
            if listener_func in listeners:
                listeners.remove(listener_func)

    def _authenticate_publisher(
        self, metadata: Dict, event_type: str
    ) -> bool:
        token = str(metadata.pop("_publisher_token", ""))
        if event_type not in self.AUTHENTICATED_PUBLISHER_EVENTS:
            metadata["_verified_publisher"] = False
            return True
        with self._lock:
            identity = self._publisher_tokens.get(token)
        if identity is None:
            return False
        service_name, allowed_events = identity
        if event_type not in allowed_events:
            return False
        metadata["source_service"] = service_name
        metadata["_verified_publisher"] = True
        return True

    @staticmethod
    def _delivery_key(
        event: Dict, source_service: str, event_type: str
    ) -> tuple:
        # BUG-01 fix: không dùng id(event) vì deepcopy thay đổi id.
        # Dùng event_id (string) làm key — đã đảm bảo unique bởi time_ns + token_hex.
        metadata = event.get("metadata", {}) if isinstance(event, dict) else {}
        return (
            str(metadata.get("event_id", "")),
            str(source_service),
            str(event_type).strip().upper(),
        )

    def verify_delivery(
        self,
        event: Dict,
        expected_source: str,
        expected_event_type: str,
    ) -> bool:
        metadata = event.get("metadata", {}) if isinstance(event, dict) else {}
        if not isinstance(metadata, dict):
            return False
        key = self._delivery_key(
            event, expected_source, self._normalize_event_type(
                expected_event_type
            )
        )
        with self._lock:
            return bool(
                str(metadata.get("source_service", "")) == expected_source
                and self._normalize_event_type(metadata.get("event_type"))
                == self._normalize_event_type(expected_event_type)
                and key in self._verified_deliveries
            )

    def register_failure_handler(
        self, handler: Callable[[str], None]
    ) -> None:
        if not callable(handler):
            raise TypeError("failure handler must be callable")
        with self._lock:
            if handler not in self._failure_handlers:
                self._failure_handlers.append(handler)

    def publish(
        self, event: Dict, require_subscriber: bool = False
    ) -> bool:
        if self._forced_unhealthy.is_set():
            return False
        if not isinstance(event, dict):
            raise TypeError("event must be a dictionary")
        metadata = event.get("metadata")
        if not isinstance(metadata, dict):
            metadata = {}
            event["metadata"] = metadata
        event_type = self._normalize_event_type(metadata.get("event_type"))
        metadata["event_type"] = event_type
        metadata.setdefault(
            "event_id", f"event_{time.time_ns()}_{secrets.token_hex(4)}"
        )

        if not self._authenticate_publisher(metadata, event_type):
            self.mark_unhealthy()
            return False

        with self._lock:
            handlers = list(self._listeners.get(event_type, []))
        subscriber_required = (
            require_subscriber
            or event_type in self.REQUIRED_SUBSCRIBER_EVENTS
        )
        if subscriber_required and not handlers:
            self.mark_unhealthy()
            return False

        delivery_key = self._delivery_key(
            event,
            str(metadata.get("source_service", "")),
            event_type,
        )
        authenticated_delivery = (
            event_type in self.AUTHENTICATED_PUBLISHER_EVENTS
        )
        if authenticated_delivery:
            with self._lock:
                self._verified_deliveries.add(delivery_key)
        delivered = True
        try:
            for handler in handlers:
                handler(event)
        except Exception:
            delivered = False
            self.mark_unhealthy()
        finally:
            if authenticated_delivery:
                with self._lock:
                    self._verified_deliveries.discard(delivery_key)

        if delivered:
            self._last_successful_publish = time.monotonic()
        return delivered

    def probe(self) -> Dict[str, object]:
        if self._forced_unhealthy.is_set():
            return {"acknowledged": False, "probe_id": ""}
        probe_id = secrets.token_urlsafe(16)
        acknowledged = {"value": False}

        def probe_listener(event: Dict) -> None:
            acknowledged["value"] = (
                event.get("payload", {}).get("probe_id") == probe_id
            )

        self.subscribe("EVENT_BUS_PROBE", probe_listener)
        try:
            delivered = self.publish(
                {
                    "metadata": {
                        "event_type": "EVENT_BUS_PROBE",
                        "source_service": "EventBusHealthProbe",
                    },
                    "payload": {"probe_id": probe_id},
                },
                require_subscriber=True,
            )
        finally:
            self.unsubscribe("EVENT_BUS_PROBE", probe_listener)
        return {
            "acknowledged": bool(delivered and acknowledged["value"]),
            "probe_id": probe_id,
        }

    def health_check(self) -> bool:
        if self._forced_unhealthy.is_set():
            return False
        try:
            return bool(self.probe()["acknowledged"])
        except Exception:
            self.mark_unhealthy()
            return False

    def collect_health_evidence(self) -> Dict[str, object]:
        try:
            result = self.probe()
            acknowledged = bool(result.get("acknowledged"))
            probe_id = str(result.get("probe_id", ""))
            return {
                "healthy": bool(acknowledged and probe_id),
                "check_type": "NONCE_ROUND_TRIP",
                "probe_nonce": probe_id,
                "nonce_received": acknowledged,
            }
        except Exception:
            self.mark_unhealthy()
            return {
                "healthy": False,
                "check_type": "NONCE_ROUND_TRIP",
                "probe_nonce": "",
                "nonce_received": False,
            }

    def mark_unhealthy(self) -> None:
        if self._forced_unhealthy.is_set():
            return
        self._forced_unhealthy.set()
        with self._lock:
            handlers = list(self._failure_handlers)
        for handler in handlers:
            try:
                handler("EVENT_BUS_UNHEALTHY")
            except Exception:
                continue

    def reset_health(self) -> bool:
        self._forced_unhealthy.clear()
        return bool(self.probe()["acknowledged"])
