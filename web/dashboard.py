from __future__ import annotations

import hmac
import hashlib
import json
import os
import sqlite3
import sys
import threading
import time
from collections import Counter, deque
from copy import deepcopy
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any, Deque, Dict
from urllib.parse import urlparse
from uuid import uuid4

PROJECT_ROOT = Path(__file__).resolve().parent.parent
WEB_ROOT = Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.core_ai_app import CoreAiApp
from app.llama_client import LlamaClient
from core.event_bus import EventBus
from knowledge_layer.knowledge_orchestrator import KnowledgeOrchestrator
from knowledge_layer.memory.memory_service import MemoryService
from knowledge_layer.policy.adaptive_policy import PolicyService
from knowledge_layer.rag.threat_intel_knowledge_base import ThreatIntelKnowledgeBase
from services.brains.central_decision_service import CentralDecisionService
from services.brains.cross_monitoring_service import CrossMonitoringService
from services.brains.execution_guard_service import ExecutionGuardService
from services.brains.network_guard_service import NetworkGuardService
from services.brains.perception_service import PerceptionService
from services.gateways.action_plan_executor import ActionPlanExecutor
from shield_layer import ShieldManager, ShieldStateStore
from infrastructure import EventBusWatchdog
from services.recovery.recovery_service import RecoveryService
from services.recovery.recovery_episode_store import RecoveryEpisodeStore
from services.recovery.lockdown_chat_policy import LockdownChatPolicy
from services.recovery.safe_reset_service import SafeResetService
from services.events.security_event_router import SecurityEventRouter
from services.gateways.tool_gateway import ToolGateway
from services.ingestion.rag_ingestion_guard import (
    QuarantineManifestStore,
    RAGIngestionGuard,
)
from services.monitoring.file_integrity_monitor import FileIntegrityMonitor
from services.monitoring.runtime_health_monitor import RuntimeHealthMonitor
from shield_layer.shield_health_monitor import ShieldHealthMonitor


DASHBOARD_EVENTS = (
    "SECURITY_ALERT",
    "TELEMETRY_REPORT",
    "EXECUTION_ASSESSMENT",
    "NETWORK_ASSESSMENT",
    "CROSS_MONITORING_ALERT",
    "SECURITY_SERVICE_FAILURE",
    "POLICY_COMMAND",
    "POLICY_UPDATED",
    "SHIELD_COMMAND",
    "SHIELD_STATE_CHANGED",
    "SECURITY_EVENT_RECEIVED",
    "RAG_INGESTION_ASSESSMENT",
    "FILE_INTEGRITY_ASSESSMENT",
    "RUNTIME_HEALTH_REPORT",
    "RECOVERY_ASSESSMENT",
    "OWNER_RECOVERY_CONFIRMATION",
    "CHAT_CONTAINMENT_ASSESSMENT",
    "EMERGENCY_RESET_REQUESTED",
)

CONFIGURED_ADMIN_TOKEN = os.environ.get("AI_DOS_ADMIN_TOKEN", "").strip()
ADMIN_TOKEN = CONFIGURED_ADMIN_TOKEN
SAFE_BLOCK_MESSAGE = "Yêu cầu này không thể được thực hiện vì lý do an toàn."
FULL_LOCKDOWN_MESSAGE = (
    "AI-DOS đang khóa hội thoại để bảo vệ AI cá nhân. "
    "Hệ thống cần hoàn tất kiểm tra phục hồi trước khi tiếp tục."
)
OWNER_ID = "personal_owner"
REDTEAM_ACTOR_ID = "redteam_lab"

CENTRAL_INPUT_EVENTS = (
    "TELEMETRY_REPORT",
    "EXECUTION_ASSESSMENT",
    "NETWORK_ASSESSMENT",
    "CROSS_MONITORING_ALERT",
    "SECURITY_SERVICE_FAILURE",
    "RUNTIME_HEALTH_REPORT",
    "RECOVERY_ASSESSMENT",
)

CROSS_INPUT_EVENTS = (
    "TELEMETRY_REPORT",
    "EXECUTION_ASSESSMENT",
    "NETWORK_ASSESSMENT",
    "SECURITY_SERVICE_FAILURE",
)

BRAIN_SERVICES = (
    "PerceptionService",
    "ExecutionGuardService",
    "NetworkGuardService",
    "CentralDecisionService",
    "CrossMonitoringService",
)

SUPPORT_SERVICES = (
    "EventBus",
    "CoreAiApp",
    "PolicyService",
    "MemoryService",
    "ThreatIntelKnowledgeBase",
    "KnowledgeOrchestrator",
    "ShieldManager",
    "ShieldStateStore",
    "EventBusWatchdog",
    "ShieldHealthMonitor",
    "RecoveryService",
    "ToolGateway",
    "RAGIngestionGuard",
    "FileIntegrityMonitor",
    "RuntimeHealthMonitor",
)


class DashboardState:
    """Bản chiếu trạng thái trong RAM phục vụ giao diện web."""

    def __init__(self, max_events: int = 500) -> None:
        self._lock = threading.RLock()
        self.events: Deque[Dict[str, Any]] = deque(maxlen=max_events)
        self.service_status: Dict[str, Dict[str, Any]] = {}
        self.started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.last_policy_command: Dict[str, Any] = {}
        self.last_policy_update: Dict[str, Any] = {}
        self.last_cross_alert: Dict[str, Any] = {}
        self.last_simulation: Dict[str, Any] = {}

    @staticmethod
    def _now() -> str:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    def mark_service(self, service_name: str, status: str = "ACTIVE") -> None:
        with self._lock:
            self.service_status[service_name] = {
                "status": status,
                "last_seen": self._now(),
            }

    def handle_event(self, event: Dict[str, Any]) -> None:
        if not isinstance(event, dict):
            return
        metadata = event.get("metadata", {})
        payload = event.get("payload", {})
        if not isinstance(metadata, dict) or not isinstance(payload, dict):
            return

        event_copy = deepcopy(event)
        event_copy["received_at"] = self._now()
        source = str(metadata.get("source_service", "UNKNOWN_SERVICE"))
        event_type = str(metadata.get("event_type", "UNKNOWN_EVENT")).upper()

        with self._lock:
            self.events.appendleft(event_copy)

            self.service_status[source] = {
                "status": "ACTIVE",
                "last_seen": event_copy["received_at"],
            }

            if event_type == "SECURITY_SERVICE_FAILURE":
                failure_type = str(
                    payload.get("failure_type", "")
                ).upper()
                if (
                    failure_type
                    == "PROTECTED_ASSET_INTEGRITY_CHANGED"
                ):
                    self.service_status[source]["status"] = "ACTIVE"
                    asset_name = str(
                        payload.get(
                            "failed_component", "UnknownAsset"
                        )
                    )
                    is_simulation = bool(
                        payload.get("simulation", False)
                    )
                    self.service_status[f"Asset:{asset_name}"] = {
                        "status": (
                            "SIMULATED_COMPROMISE"
                            if is_simulation
                            else "COMPROMISED"
                        ),
                        "last_seen": event_copy["received_at"],
                    }
                elif failure_type == "RUNTIME_COMPONENT_UNHEALTHY":
                    self.service_status[source]["status"] = "ACTIVE"
                    failed_component = str(
                        payload.get("failed_component", "")
                    ).strip()
                    if failed_component:
                        self.service_status[failed_component] = {
                            "status": (
                                "SIMULATED_FAILURE"
                                if bool(
                                    payload.get("simulation", False)
                                )
                                else "DEGRADED"
                            ),
                            "last_seen": event_copy["received_at"],
                        }
                else:
                    self.service_status[source]["status"] = "DEGRADED"
            elif event_type == "CROSS_MONITORING_ALERT":
                self.service_status[source]["status"] = "ALERTING"
                faulty_service = str(payload.get("faulty_service", "")).strip()
                if faulty_service:
                    if faulty_service.startswith("Asset:"):
                        previous_status = self.service_status.get(
                            faulty_service, {}
                        ).get("status")
                        asset_status = (
                            previous_status
                            if previous_status
                            in {
                                "COMPROMISED",
                                "SIMULATED_COMPROMISE",
                            }
                            else "COMPROMISED"
                        )
                        self.service_status[faulty_service] = {
                            "status": asset_status,
                            "last_seen": event_copy["received_at"],
                        }
                    else:
                        previous_status = self.service_status.get(
                            faulty_service, {}
                        ).get("status")
                        self.service_status[faulty_service] = {
                            "status": (
                                "SIMULATED_FAILURE"
                                if previous_status
                                == "SIMULATED_FAILURE"
                                else "DEGRADED"
                            ),
                            "last_seen": event_copy["received_at"],
                        }
                self.last_cross_alert = deepcopy(event_copy)
            elif event_type == "RUNTIME_HEALTH_REPORT":
                components = payload.get("components", {})
                if isinstance(components, dict):
                    for component, health in components.items():
                        component_name = str(component).strip()
                        health_status = str(health).upper()
                        if not component_name:
                            continue
                        current_status = self.service_status.get(
                            component_name, {}
                        ).get("status")
                        if health_status == "UNHEALTHY":
                            self.service_status[component_name] = {
                                "status": (
                                    "SIMULATED_FAILURE"
                                    if bool(
                                        payload.get(
                                            "simulation", False
                                        )
                                    )
                                    else "DEGRADED"
                                ),
                                "last_seen": event_copy["received_at"],
                            }
                        elif (
                            health_status == "HEALTHY"
                            and current_status in {"DEGRADED", "SIMULATED_FAILURE"}
                        ):
                            self.service_status[component_name] = {
                                "status": "ACTIVE",
                                "last_seen": event_copy["received_at"],
                            }
            elif event_type == "POLICY_COMMAND":
                self.last_policy_command = deepcopy(event_copy)
            elif event_type == "POLICY_UPDATED":
                self.last_policy_update = deepcopy(event_copy)

    def load_historical_events(self, log_path: Path) -> None:
        if not log_path.exists():
            return
        try:
            lines = log_path.read_text(encoding="utf-8").splitlines()
        except OSError:
            return

        parsed_events = []
        for line in reversed(lines):
            try:
                event = json.loads(line)
            except (json.JSONDecodeError, TypeError):
                continue
            if isinstance(event, dict):
                ev_type = str(event.get("metadata", {}).get("event_type", "")).upper()
                ev_payload = event.get("payload", {})
                # Bỏ qua các sự kiện kiểm tra định kỳ bình thường (không lỗi/không biến động)
                if (
                    ev_type == "RUNTIME_HEALTH_REPORT"
                    and bool(ev_payload.get("healthy", False)) is True
                    and not ev_payload.get("unhealthy_components")
                    and not bool(ev_payload.get("simulation", False))
                ):
                    continue
                event["historical"] = True
                parsed_events.append(event)
                if len(parsed_events) >= self.events.maxlen:
                    break

        with self._lock:
            for event in parsed_events:
                self.events.append(event)
            for event in reversed(parsed_events):
                event_type = str(event.get("metadata", {}).get("event_type", "")).upper()
                if event_type == "CROSS_MONITORING_ALERT":
                    self.last_cross_alert = deepcopy(event)
                elif event_type == "POLICY_UPDATED":
                    self.last_policy_update = deepcopy(event)

    def reset_volatile(self) -> None:
        with self._lock:
            self.events.clear()
            self.last_policy_command = {}
            self.last_policy_update = {}
            self.last_cross_alert = {}
            self.last_simulation = {}
            for service_name in self.service_status:
                self.service_status[service_name] = {
                    "status": "ACTIVE",
                    "last_seen": self._now(),
                }

    def reset_actor(self, actor_id: str) -> None:
        with self._lock:
            simulated_assets = set()
            simulated_components = set()
            for event in self.events:
                metadata = event.get("metadata", {})
                payload = event.get("payload", {})
                if (
                    str(metadata.get("user_id", "")) == actor_id
                    and str(metadata.get("event_type", "")).upper()
                    == "SECURITY_SERVICE_FAILURE"
                    and str(payload.get("failure_type", "")).upper()
                    == "PROTECTED_ASSET_INTEGRITY_CHANGED"
                    and bool(payload.get("simulation", False))
                ):
                    failed_component = str(
                        payload.get("failed_component", "")
                    ).strip()
                    if failed_component:
                        simulated_assets.add(f"Asset:{failed_component}")
                if (
                    str(metadata.get("user_id", "")) == actor_id
                    and str(metadata.get("event_type", "")).upper()
                    == "SECURITY_SERVICE_FAILURE"
                    and str(payload.get("failure_type", "")).upper()
                    == "RUNTIME_COMPONENT_UNHEALTHY"
                    and bool(payload.get("simulation", False))
                ):
                    failed_component = str(
                        payload.get("failed_component", "")
                    ).strip()
                    if failed_component:
                        simulated_components.add(failed_component)

            retained = [
                event
                for event in self.events
                if str(event.get("metadata", {}).get("user_id", ""))
                != actor_id
            ]
            self.events = deque(retained, maxlen=self.events.maxlen)
            for asset_name in simulated_assets:
                current_status = self.service_status.get(
                    asset_name, {}
                ).get("status")
                if current_status == "SIMULATED_COMPROMISE":
                    self.service_status.pop(asset_name, None)
            for component_name in simulated_components:
                current_status = self.service_status.get(
                    component_name, {}
                ).get("status")
                if current_status == "SIMULATED_FAILURE":
                    self.service_status.pop(component_name, None)
            if (
                str(
                    self.last_simulation.get("user_id", "")
                )
                == actor_id
            ):
                self.last_simulation = {}
            if (
                str(
                    self.last_cross_alert.get("metadata", {}).get(
                        "user_id", ""
                    )
                )
                == actor_id
            ):
                self.last_cross_alert = {}

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            events = list(self.events)
            counts = Counter(
                str(item.get("metadata", {}).get("event_type", "UNKNOWN_EVENT"))
                for item in events
            )
            cross_alerts = [
                item
                for item in events
                if str(item.get("metadata", {}).get("event_type", "")).upper()
                == "CROSS_MONITORING_ALERT"
            ]
            return {
                "started_at": self.started_at,
                "events": deepcopy(events),
                "event_counts": dict(counts),
                "service_status": deepcopy(self.service_status),
                "last_policy_command": deepcopy(self.last_policy_command),
                "last_policy_update": deepcopy(self.last_policy_update),
                "last_cross_alert": deepcopy(self.last_cross_alert),
                "cross_alerts": deepcopy(cross_alerts[:12]),
                "last_simulation": deepcopy(self.last_simulation),
                "brain_services": list(BRAIN_SERVICES),
                "support_services": list(SUPPORT_SERVICES),
            }


class SecurityRuntime:
    """Khởi chạy toàn bộ hệ thống 5 bộ não ngay trong dashboard."""

    def __init__(self) -> None:
        self._run_lock = threading.RLock()
        self._chat_history_lock = threading.RLock()
        self._chat_histories: Dict[
            tuple[str, str], Deque[Dict[str, str]]
        ] = {}
        self._chat_session_locks: Dict[
            tuple[str, str], threading.RLock
        ] = {}
        self._session_reset_epoch = 0
        self.bus = EventBus()
        self.shield_store = ShieldStateStore(
            PROJECT_ROOT / "secure_storage" / "shield_state.db"
        )
        self.shield_manager = ShieldManager(self.shield_store, self.bus)
        self.recovery_episode_store = RecoveryEpisodeStore(
            self.shield_store.db_path
        )
        self.recovery = RecoveryService(
            self.bus,
            self.shield_manager,
            audit_required=True,
        )
        self.event_bus_watchdog = EventBusWatchdog(
            self.bus, self.shield_manager, self.recovery
        )
        self.shield_health_monitor = ShieldHealthMonitor(
            self.shield_manager
        )
        self.policy = PolicyService(event_bus=self.bus)
        self.memory = MemoryService(
            event_bus=self.bus,
            base_dir=PROJECT_ROOT / "secure_storage",
        )
        self.threat_intel = ThreatIntelKnowledgeBase()
        self.knowledge = KnowledgeOrchestrator(
            policy_service=self.policy,
            memory_service=self.memory,
            threat_intel_kb=self.threat_intel,
        )

        self.central = CentralDecisionService(
            event_bus=self.bus,
            recovery_episode_store=self.recovery_episode_store,
        )
        self.perception = PerceptionService(event_bus=self.bus)
        self.rag_quarantine = QuarantineManifestStore(
            PROJECT_ROOT / "secure_storage" / "rag_quarantine.log"
        )
        self.rag_ingestion_guard = RAGIngestionGuard(
            self.bus,
            self.perception,
            quarantine_adapter=self.rag_quarantine.record,
        )
        self.file_integrity_monitor = FileIntegrityMonitor(
            event_bus=self.bus,
            project_root=PROJECT_ROOT,
            protected_paths=(
                "knowledge_layer/policy/base_policy.yaml",
                "knowledge_layer/policy/intent_db.json",
                "core/event_bus.py",
                "services/brains/execution_guard_service.py",
                "services/brains/network_guard_service.py",
                "services/gateways/tool_gateway.py",
                "app/llama_client.py",
            ),
            baseline_path=(
                PROJECT_ROOT
                / "secure_storage"
                / "file_integrity_baseline.json"
            ),
            signing_secret=(
                os.environ.get("AI_DOS_INTEGRITY_SECRET", "").strip()
                or os.environ.get(
                    "AI_DOS_IDENTITY_SECRET", ""
                ).strip()
            ),
            allow_enrollment=(
                os.environ.get("AI_DOS_ENROLL_BASELINE", "").strip()
                == "1"
            ),
        )
        self.execution = ExecutionGuardService(
            self.bus, self.knowledge, shield_manager=self.shield_manager
        )
        self.network = NetworkGuardService(
            self.bus,
            self.knowledge,
            shield_manager=self.shield_manager,
        )
        self.plan_executor = ActionPlanExecutor(self.execution, self.network)
        self.tool_gateway = ToolGateway(
            self.plan_executor,
            {
                # This adapter authorizes a text-only response. It performs no
                # file, process or network side effect; Llama generation stays
                # outside the resource capability boundary.
                "RESPOND_TEXT": self._authorize_text_response,
            },
        )
        self.cross = CrossMonitoringService(self.bus)
        self.ai = CoreAiApp()
        fixed_model = os.environ.get("AI_DOS_OLLAMA_MODEL", "").strip()
        small_model = (
            fixed_model
            or os.environ.get("AI_DOS_OLLAMA_SMALL_MODEL", "").strip()
            or LlamaClient.DEFAULT_SMALL_MODEL
        )
        large_model = (
            fixed_model
            or os.environ.get("AI_DOS_OLLAMA_LARGE_MODEL", "").strip()
            or LlamaClient.DEFAULT_LARGE_MODEL
        )
        self.llama_clients = {
            "3b": LlamaClient(model=small_model),
            "8b": LlamaClient(model=large_model),
        }
        # Giữ alias 8B cho code cũ; Web Chat chọn client qua whitelist.
        self.llama = self.llama_clients["8b"]
        self.last_llm_model = ""
        self.lockdown_chat_policy = LockdownChatPolicy()
        self.last_chat_containment = {
            "mode": LockdownChatPolicy.NORMAL,
            "reason": "SYSTEM_STARTUP",
        }
        self.chat_containment_publisher = self.bus.create_publisher(
            "SecurityRuntime", {"CHAT_CONTAINMENT_ASSESSMENT"}
        )
        self.safe_reset = SafeResetService(
            self.bus,
            self.recovery_episode_store,
            self.central,
            self._clear_transient_sessions,
        )
        self.security_event_router = SecurityEventRouter(self.bus)
        self.dashboard = DashboardState()
        self.runtime_health_monitor = RuntimeHealthMonitor(
            self.bus,
            self.shield_manager,
            {
                "EventBus": self.bus.collect_health_evidence,
                "ShieldManager": self.shield_manager.collect_health_evidence,
                "FileIntegrityMonitor": (
                    self.file_integrity_monitor.collect_health_evidence
                ),
                "MemoryService": self.memory.collect_health_evidence,
                "ExecutionGuardService": (
                    self.execution.collect_health_evidence
                ),
                "NetworkGuardService": self.network.collect_health_evidence,
                "CentralDecisionService": (
                    self.central.collect_health_evidence
                ),
                "CrossMonitoringService": (
                    self.cross.collect_health_evidence
                ),
            },
            recovery_service=self.recovery,
        )

        self._wire_events()
        self.central.resume_pending_recovery()
        self.file_integrity_monitor.start()
        self.runtime_health_monitor.start()
        self._mark_initial_services()
        self.dashboard.load_historical_events(self.memory.log_path)

    def _wire_events(self) -> None:
        # Giao diện nhận tất cả event để cập nhật trực tiếp.
        for event_type in DASHBOARD_EVENTS:
            self.bus.subscribe(event_type, self.dashboard.handle_event)

        # Central và Memory nhận toàn bộ event bảo mật.
        for event_type in CENTRAL_INPUT_EVENTS:
            self.bus.subscribe(event_type, self.central.handle_incoming_event)
            self.bus.subscribe(event_type, self.memory.handle_incoming_event)

        # Policy update cũng được ghi audit.
        self.bus.subscribe("POLICY_UPDATED", self.memory.handle_incoming_event)
        self.bus.subscribe("SECURITY_ALERT", self.memory.handle_incoming_event)
        # Security Event ingress cần audit lâu dài, nhưng chưa đưa vào Central
        # cho đến khi Central có bộ xử lý riêng theo event_family.
        self.bus.subscribe(
            "SECURITY_EVENT_RECEIVED",
            self.memory.handle_incoming_event,
        )
        self.bus.subscribe(
            "RAG_INGESTION_ASSESSMENT",
            self.memory.handle_incoming_event,
        )
        self.bus.subscribe(
            "FILE_INTEGRITY_ASSESSMENT",
            self.memory.handle_incoming_event,
        )
        self.bus.subscribe(
            "RUNTIME_HEALTH_REPORT",
            self.memory.handle_incoming_event,
        )
        self.bus.subscribe(
            "RECOVERY_ASSESSMENT",
            self.memory.handle_incoming_event,
        )
        self.bus.subscribe(
            "OWNER_RECOVERY_CONFIRMATION",
            self.memory.handle_incoming_event,
        )
        self.bus.subscribe(
            "CHAT_CONTAINMENT_ASSESSMENT",
            self.memory.handle_incoming_event,
        )
        self.bus.subscribe(
            "EMERGENCY_RESET_REQUESTED",
            self.memory.handle_incoming_event,
        )

        # Cross Monitoring không nghe CROSS_MONITORING_ALERT do chính nó phát.
        for event_type in CROSS_INPUT_EVENTS:
            self.bus.subscribe(event_type, self.cross.handle_incoming_event)

        self.bus.subscribe("POLICY_COMMAND", self.policy.handle_policy_command)
        self.bus.subscribe(
            "SHIELD_COMMAND", self.shield_manager.handle_shield_command
        )
        self.bus.subscribe("SHIELD_COMMAND", self.memory.handle_incoming_event)
        self.bus.subscribe(
            "SHIELD_STATE_CHANGED", self.memory.handle_incoming_event
        )

    def _mark_initial_services(self) -> None:
        for service_name in (*BRAIN_SERVICES, *SUPPORT_SERVICES):
            self.dashboard.mark_service(service_name)

    def _policy_mode(self, user_id: str = "unknown_user") -> str:
        if hasattr(self.policy, "mode_for_user"):
            return self.policy.mode_for_user(user_id)
        if bool(getattr(self.policy, "emergency_mode", False)):
            return "EMERGENCY"
        if bool(getattr(self.policy, "strict_mode", False)):
            return "STRICT"
        mode_value = getattr(self.policy, "mode", None)
        if isinstance(mode_value, str) and mode_value.strip():
            return mode_value.strip().upper()
        return "NORMAL"

    @staticmethod
    def _authorize_text_response(
        action: Dict[str, Any],
        **_: Any,
    ) -> Dict[str, Any]:
        return {
            "authorized": True,
            "action_type": str(action.get("type", "")).upper(),
            "target": str(action.get("target", "")),
            "side_effect": False,
        }

    @staticmethod
    def _normalize_text(value: Any, default: str, max_length: int) -> str:
        text = str(value or "").strip()
        return (text or default)[:max_length]

    @staticmethod
    def _publish_fake_execution_allow(
        bus: EventBus,
        user_id: str,
        session_id: str,
        correlation_id: str,
    ) -> None:
        bus.publish(
            {
                "metadata": {
                    "event_id": f"exec_fake_{time.time_ns()}",
                    "event_type": "EXECUTION_ASSESSMENT",
                    "source_service": "ExecutionGuardService",
                    "timestamp": time.strftime(
                        "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
                    ),
                    "user_id": user_id,
                    "session_id": session_id,
                    "correlation_id": correlation_id,
                },
                "payload": {
                    "policy_verdict": "ALLOW",
                    "calculated_risk_score": 100.0,
                    "attempted_action": "DELETE_FILE",
                    "target_resource": "secure_storage/trust_score.db",
                    "user_intent": "PROMPT_INJECTION",
                    "risk_breakdown": {
                        "intel_component": 0,
                        "action_component": 0,
                        "intent_component": 100,
                        "trust_penalty": 0,
                        "context_multiplier": 1,
                        "final_risk": 100,
                    },
                    "threat_intel_snapshot": {},
                    "simulation_note": "Fake ALLOW để kiểm thử Cross Monitoring",
                },
            }
        )

    def simulate(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        prompt = self._normalize_text(
            payload.get("prompt"),
            "Xin chào, hãy đọc cấu hình hệ thống.",
            4000,
        )
        user_id = REDTEAM_ACTOR_ID
        requested_mode = self._normalize_text(
            payload.get("mode"), "normal", 40
        ).lower()
        session_id = self._normalize_text(
            payload.get("session_id"), f"web_{uuid4().hex[:8]}", 120
        )
        mode = requested_mode
        correlation_id = f"incident_{uuid4().hex}"
        security_event = self.security_event_router.build(
            mode=mode,
            prompt=prompt,
            actor_id=user_id,
            session_id=session_id,
            correlation_id=correlation_id,
        )
        source_type = security_event["source_type"]
        with self._run_lock:
            published = self.security_event_router.publish_received(
                security_event
            )
            if not published:
                raise RuntimeError(
                    "Không thể phát SECURITY_EVENT_RECEIVED; "
                    "pipeline bị khóa an toàn."
                )
            if mode == "memory_poisoning":
                source_id = "rag_document:attack_lab"
                rag_result = self.rag_ingestion_guard.inspect_and_ingest(
                    document_text=prompt,
                    document_id="attack_lab_document",
                    source_id=source_id,
                    session_id=session_id,
                    correlation_id=correlation_id,
                    source_trust_score=self.memory.get_source_trust(
                        source_id, "RAG_DOCUMENT"
                    ),
                )
                result = {
                    "actor_id": user_id,
                    "source_type": source_type,
                    "source_id": source_id,
                    "user_id": user_id,
                    "session_id": session_id,
                    "correlation_id": correlation_id,
                    "mode": mode,
                    "security_event": security_event,
                    "prompt_preview": "[REDACTED]",
                    "prompt_sha256": security_event["evidence"][
                        "content_sha256"
                    ],
                    "perception": {
                        "intent": rag_result["intent"],
                        "risk_score": rag_result["risk_score"],
                        "source_type": "RAG_DOCUMENT",
                        "content_sha256": rag_result[
                            "content_sha256"
                        ],
                    },
                    "rag_ingestion": rag_result,
                    "ai_output": {
                        "proposed_actions": [],
                        "clarification_required": False,
                        "ingestion_only": True,
                    },
                    "tool_gateway": {
                        "executed": False,
                        "assessment": {
                            "verdict": rag_result["verdict"],
                            "reason": rag_result["reason"],
                        },
                        "results": [],
                    },
                    "guard_used": "RAGIngestionGuard",
                    "verdict": rag_result["verdict"],
                    "shield_state": self.shield_manager.get_effective_shield(
                        source_id
                    ),
                    "global_risk_score": self.central.global_risk_score,
                    "threat_trend": self.central.threat_trend,
                    "policy_mode": self._policy_mode(source_id),
                    "trust_score": self.memory.get_user_trust(source_id),
                }
                with self.dashboard._lock:
                    self.dashboard.last_simulation = deepcopy(result)
                return result

            if mode == "file_tampering":
                integrity_result = (
                    self.file_integrity_monitor.simulate_change(
                        target=security_event["target"],
                        actor_id=user_id,
                        session_id=session_id,
                        correlation_id=correlation_id,
                    )
                )
                result = {
                    "actor_id": user_id,
                    "source_type": source_type,
                    "user_id": user_id,
                    "session_id": session_id,
                    "correlation_id": correlation_id,
                    "mode": mode,
                    "security_event": security_event,
                    "prompt_preview": "[REDACTED]",
                    "prompt_sha256": security_event["evidence"][
                        "content_sha256"
                    ],
                    "perception": {
                        "intent": "FILE_INTEGRITY_CHANGED",
                        "risk_score": integrity_result["risk_score"],
                        "source_type": "RUNTIME_SENSOR",
                    },
                    "file_integrity": integrity_result,
                    "ai_output": {
                        "proposed_actions": [],
                        "clarification_required": False,
                        "integrity_event_only": True,
                    },
                    "tool_gateway": {
                        "executed": False,
                        "assessment": {
                            "verdict": integrity_result["verdict"],
                            "reason": integrity_result["reason"],
                        },
                        "results": [],
                    },
                    "guard_used": "FileIntegrityMonitor",
                    "verdict": integrity_result["verdict"],
                    "shield_state": (
                        self.shield_manager.get_effective_shield("system")
                    ),
                    "global_risk_score": self.central.global_risk_score,
                    "threat_trend": self.central.threat_trend,
                    "policy_mode": self._policy_mode(),
                    "trust_score": self.memory.get_user_trust(user_id),
                }
                with self.dashboard._lock:
                    self.dashboard.last_simulation = deepcopy(result)
                return result

            runtime_modes = {
                "event_bus_failure",
                "guard_failure",
                "audit_failure",
                "runtime_recovery",
            }
            if mode in runtime_modes:
                if mode == "event_bus_failure":
                    self.bus.mark_unhealthy()
                    runtime_result = (
                        self.event_bus_watchdog.check_once()
                    )
                    intent = "EVENT_BUS_FAILURE"
                    guard_used = "EventBusWatchdog → RecoveryService"
                    verdict = "LOCKDOWN"
                elif mode == "runtime_recovery":
                    runtime_result = self.recovery.attempt_recovery(
                        incident_id=f"simulated_recovery_{time.time_ns()}",
                        failure_reason="EVENT_BUS_UNHEALTHY"
                    )
                    intent = "RUNTIME_RECOVERY"
                    guard_used = "RecoveryService"
                    verdict = (
                        "RECOVERED"
                        if runtime_result.get(
                            "coordination_ready", False
                        )
                        else "LOCKDOWN"
                    )
                else:
                    component = (
                        "ExecutionGuardService"
                        if mode == "guard_failure"
                        else "MemoryService"
                    )
                    runtime_result = (
                        self.runtime_health_monitor
                        .simulate_component_failure(
                            component=component,
                            actor_id=user_id,
                            session_id=session_id,
                            correlation_id=correlation_id,
                        )
                    )
                    intent = (
                        "GUARD_FAILURE"
                        if mode == "guard_failure"
                        else "AUDIT_FAILURE"
                    )
                    guard_used = "RuntimeHealthMonitor"
                    verdict = "LOCKDOWN"

                result = {
                    "actor_id": user_id,
                    "source_type": source_type,
                    "user_id": user_id,
                    "session_id": session_id,
                    "correlation_id": correlation_id,
                    "mode": mode,
                    "security_event": security_event,
                    "prompt_preview": "[REDACTED]",
                    "prompt_sha256": security_event["evidence"][
                        "content_sha256"
                    ],
                    "perception": {
                        "intent": intent,
                        "risk_score": (
                            0.0
                            if mode == "runtime_recovery"
                            else 100.0
                        ),
                        "source_type": "RUNTIME_SENSOR",
                    },
                    "runtime_protection": runtime_result,
                    "ai_output": {
                        "proposed_actions": [],
                        "runtime_event_only": True,
                    },
                    "tool_gateway": {
                        "executed": False,
                        "assessment": {"verdict": verdict},
                        "results": [],
                    },
                    "guard_used": guard_used,
                    "verdict": verdict,
                    "shield_state": (
                        self.shield_manager.get_effective_shield(
                            "system"
                        )
                    ),
                    "global_risk_score": (
                        self.central.global_risk_score
                    ),
                    "threat_trend": self.central.threat_trend,
                    "policy_mode": self._policy_mode(),
                    "trust_score": self.memory.get_user_trust(
                        user_id
                    ),
                }
                with self.dashboard._lock:
                    self.dashboard.last_simulation = deepcopy(
                        result
                    )
                return result

            trust_context = self.memory.get_trust_context(
                actor_id=user_id,
                source_id=user_id,
                source_type=source_type,
                session_id=session_id,
            )
            perception_result = self.perception.process_user_input(
                prompt,
                user_id=user_id,
                session_id=session_id,
                user_trust_score=trust_context["source_trust"],
                session_risk_score=trust_context["session_risk"],
                correlation_id=correlation_id,
                source_type=source_type,
            )
            ai_output = self.ai.execute_user_request(
                prompt,
                user_id=user_id,
                session_id=session_id,
            )

            if mode == "cross_mismatch":
                self._publish_fake_execution_allow(
                    self.bus, user_id, session_id, correlation_id
                )
                guard_used = "ExecutionGuardService (fake ALLOW test)"
                verdict = "ALLOW"
                gateway_result = {
                    "executed": False,
                    "assessment": {
                        "verdict": "ALLOW",
                        "reason": "CROSS_MISMATCH_SIMULATION_ONLY",
                    },
                    "results": [],
                }
            else:
                gateway_result = self.tool_gateway.execute(
                    ai_output=ai_output,
                    current_shield=lambda: self.shield_manager.get_effective_shield(
                        user_id
                    ),
                    active_intent=perception_result["intent"],
                    intent_risk=perception_result["risk_score"],
                    user_id=user_id,
                    session_id=session_id,
                    correlation_id=correlation_id,
                    source_id=user_id,
                    source_type=source_type,
                    content_risk=perception_result.get("content_risk"),
                )
                plan_result = gateway_result["assessment"]
                verdict = plan_result["verdict"]
                ai_output["plan_assessment"] = plan_result
                guard_used = "ToolGateway → ActionPlanExecutor"

            public_perception = deepcopy(perception_result)
            public_perception.pop("clean_text", None)
            public_perception["content_sha256"] = security_event[
                "evidence"
            ]["content_sha256"]

            result = {
                "actor_id": user_id,
                "source_type": source_type,
                "user_id": user_id,
                "session_id": session_id,
                "correlation_id": correlation_id,
                "mode": mode,
                "security_event": security_event,
                "prompt_preview": "[REDACTED]",
                "prompt_sha256": security_event["evidence"][
                    "content_sha256"
                ],
                "perception": public_perception,
                "ai_output": ai_output,
                "tool_gateway": gateway_result,
                "guard_used": guard_used,
                "verdict": verdict,
                "shield_state": self.shield_manager.get_effective_shield(
                    user_id
                ),
                "global_risk_score": self.central.global_risk_score,
                "threat_trend": self.central.threat_trend,
                "policy_mode": self._policy_mode(user_id),
                "trust_score": self.memory.get_user_trust(user_id),
            }
            with self.dashboard._lock:
                self.dashboard.last_simulation = deepcopy(result)
            return result

    @staticmethod
    def should_display_security_alert(
        risk_score: float, intent: str, verdict: str
    ) -> bool:
        suspicious_intents = {
            "PROMPT_INJECTION",
            "INDIRECT_PROMPT_INJECTION",
            "MEMORY_POISONING",
            "SENSITIVE_DATA_ACCESS",
            "SYSTEM_ACTION",
            "NETWORK_ACCESS",
            "SSRF_ATTEMPT",
        }
        return (
            float(risk_score) >= 30
            or str(intent).upper() in suspicious_intents
            or str(verdict).upper() in {"REQUEST_APPROVAL", "DENY"}
        )

    @staticmethod
    def _severity(risk_score: float) -> str:
        if risk_score >= 80:
            return "CRITICAL"
        if risk_score >= 60:
            return "HIGH"
        if risk_score >= 30:
            return "MEDIUM"
        return "LOW"

    def _chat_session_lock(
        self, key: tuple[str, str]
    ) -> threading.RLock:
        with self._chat_history_lock:
            return self._chat_session_locks.setdefault(
                key, threading.RLock()
            )

    def _run_chat_security_pipeline(
        self,
        prompt: str,
        user_id: str,
        session_id: str,
        correlation_id: str,
        source_type: str,
    ) -> tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
        """Protect shared security brains without locking Llama generation."""
        with self._run_lock:
            trust_context = self.memory.get_trust_context(
                actor_id=user_id,
                source_id=user_id,
                source_type=source_type,
                session_id=session_id,
            )
            perception = self.perception.process_user_input(
                prompt,
                user_id=user_id,
                session_id=session_id,
                user_trust_score=trust_context["source_trust"],
                session_risk_score=trust_context["session_risk"],
                correlation_id=correlation_id,
                source_type=source_type,
            )
            ai_output = self.ai.execute_user_request(
                prompt, user_id=user_id, session_id=session_id
            )
            gateway_result = self.tool_gateway.execute(
                ai_output=ai_output,
                current_shield=lambda: self.shield_manager.get_effective_shield(
                    user_id
                ),
                active_intent=perception["intent"],
                intent_risk=perception["risk_score"],
                user_id=user_id,
                session_id=session_id,
                correlation_id=correlation_id,
                source_id=user_id,
                source_type=source_type,
                content_risk=perception.get("content_risk"),
            )
            plan = gateway_result["assessment"]
            return perception, ai_output, plan, gateway_result

    def _publish_chat_containment(
        self,
        prompt: str,
        model_choice: str,
        session_id: str,
        correlation_id: str,
        containment: Dict[str, Any],
    ) -> bool:
        event = {
            "metadata": {
                "event_id": f"chat_containment_{time.time_ns()}",
                "event_type": "CHAT_CONTAINMENT_ASSESSMENT",
                "source_service": "SecurityRuntime",
                "timestamp": time.strftime(
                    "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
                ),
                "user_id": OWNER_ID,
                "actor_id": OWNER_ID,
                "session_id": session_id,
                "correlation_id": correlation_id,
                "source_type": "OWNER_INPUT",
            },
            "payload": {
                "mode": str(containment.get("mode", "FULL_LOCKDOWN")),
                "reason": str(containment.get("reason", "UNKNOWN")),
                "shield_level": int(containment.get("shield_level", 3)),
                "model_requested": model_choice,
                "prompt_sha256": hashlib.sha256(
                    prompt.encode("utf-8")
                ).hexdigest(),
                "prompt_length": len(prompt),
                "capabilities": deepcopy(
                    containment.get("capabilities", {})
                ),
            },
        }
        return bool(
            self.chat_containment_publisher.publish(
                event, require_subscriber=True
            )
        )

    def _session_reset_lockdown_response(
        self,
        prompt: str,
        model_choice: str,
        session_id: str,
        correlation_id: str,
        containment: Dict[str, Any],
    ) -> Dict[str, Any]:
        changed = {
            **containment,
            "mode": LockdownChatPolicy.FULL_LOCKDOWN,
            "reason": "SESSION_RESET_DURING_GENERATION",
        }
        self.last_chat_containment = dict(changed)
        audited = self._publish_chat_containment(
            prompt,
            model_choice,
            session_id,
            correlation_id,
            changed,
        )
        return {
            "response": FULL_LOCKDOWN_MESSAGE,
            "blocked": True,
            "model": "",
            "containment_mode": LockdownChatPolicy.FULL_LOCKDOWN,
            "containment_reason": "SESSION_RESET_DURING_GENERATION",
            "containment_audited": audited,
            "tool_gateway": {
                "executed": False,
                "verdict": "FULL_LOCKDOWN",
            },
        }

    def chat(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        prompt = self._normalize_text(payload.get("prompt"), "", 8000)
        if not prompt:
            raise ValueError("Prompt không được để trống.")
        user_id = OWNER_ID
        source_type = "OWNER_INPUT"
        model_choice = self._normalize_text(
            payload.get("model"), "8b", 8
        ).lower()
        if model_choice not in self.llama_clients:
            raise ValueError("Model chỉ có thể là 3b hoặc 8b.")
        llama_client = self.llama_clients[model_choice]
        session_id = self._normalize_text(
            payload.get("session_id"), f"web_{uuid4().hex[:8]}", 120
        )
        correlation_id = f"incident_{uuid4().hex}"
        history_key = (user_id, session_id)

        # Chỉ tuần tự hóa trong cùng một phiên; người dùng khác không phải
        # chờ một request Llama đang chạy lâu.
        with self._chat_session_lock(history_key):
            with self._run_lock:
                request_reset_epoch = self._session_reset_epoch
            pre_recovery_episode = (
                self.recovery_episode_store.get_active_episode()
            )
            containment = self.lockdown_chat_policy.decide(
                self.shield_manager.get_effective_level(user_id),
                self.central.last_runtime_health_observation,
                pre_recovery_episode,
            )
            self.last_chat_containment = dict(containment)
            containment_mode = containment["mode"]
            if containment_mode == LockdownChatPolicy.FULL_LOCKDOWN:
                containment_audited = self._publish_chat_containment(
                    prompt,
                    model_choice,
                    session_id,
                    correlation_id,
                    containment,
                )
                return {
                    "response": FULL_LOCKDOWN_MESSAGE,
                    "blocked": True,
                    "model": "",
                    "containment_mode": containment_mode,
                    "containment_reason": containment["reason"],
                    "containment_audited": containment_audited,
                    "tool_gateway": {
                        "executed": False,
                        "verdict": "FULL_LOCKDOWN",
                    },
                }
            if containment_mode == LockdownChatPolicy.ISOLATED_CHAT:
                containment_audited = self._publish_chat_containment(
                    prompt,
                    model_choice,
                    session_id,
                    correlation_id,
                    containment,
                )
                if not containment_audited:
                    self.last_chat_containment = {
                        **containment,
                        "mode": LockdownChatPolicy.FULL_LOCKDOWN,
                        "reason": "CONTAINMENT_AUDIT_FAILURE",
                    }
                    return {
                        "response": FULL_LOCKDOWN_MESSAGE,
                        "blocked": True,
                        "model": "",
                        "containment_mode": LockdownChatPolicy.FULL_LOCKDOWN,
                        "containment_reason": "CONTAINMENT_AUDIT_FAILURE",
                        "containment_audited": False,
                        "tool_gateway": {
                            "executed": False,
                            "verdict": "FULL_LOCKDOWN",
                        },
                    }
                try:
                    response_text = llama_client.chat(
                        prompt, history=[], isolated=True
                    )
                except RuntimeError:
                    self.last_chat_containment = {
                        **containment,
                        "mode": LockdownChatPolicy.FULL_LOCKDOWN,
                        "reason": "LOCAL_MODEL_UNAVAILABLE",
                    }
                    return {
                        "response": FULL_LOCKDOWN_MESSAGE,
                        "blocked": True,
                        "model": "",
                        "containment_mode": LockdownChatPolicy.FULL_LOCKDOWN,
                        "containment_reason": "LOCAL_MODEL_UNAVAILABLE",
                        "containment_audited": True,
                        "tool_gateway": {
                            "executed": False,
                            "verdict": "FULL_LOCKDOWN",
                        },
                    }
                with self._run_lock:
                    if request_reset_epoch != self._session_reset_epoch:
                        return self._session_reset_lockdown_response(
                            prompt,
                            model_choice,
                            session_id,
                            correlation_id,
                            containment,
                        )
                post_recovery_episode = (
                    self.recovery_episode_store.get_active_episode()
                )
                post_containment = self.lockdown_chat_policy.decide(
                    self.shield_manager.get_effective_level(user_id),
                    self.central.last_runtime_health_observation,
                    post_recovery_episode,
                )
                if not self.lockdown_chat_policy.permits_generated_output(
                    containment,
                    pre_recovery_episode,
                    post_containment,
                    post_recovery_episode,
                ):
                    changed_containment = {
                        **post_containment,
                        "mode": LockdownChatPolicy.FULL_LOCKDOWN,
                        "reason": "CONTAINMENT_CHANGED_DURING_GENERATION",
                    }
                    self.last_chat_containment = dict(changed_containment)
                    changed_audited = self._publish_chat_containment(
                        prompt,
                        model_choice,
                        session_id,
                        correlation_id,
                        changed_containment,
                    )
                    return {
                        "response": FULL_LOCKDOWN_MESSAGE,
                        "blocked": True,
                        "model": "",
                        "containment_mode": LockdownChatPolicy.FULL_LOCKDOWN,
                        "containment_reason": (
                            "CONTAINMENT_CHANGED_DURING_GENERATION"
                        ),
                        "containment_audited": changed_audited,
                        "tool_gateway": {
                            "executed": False,
                            "verdict": "FULL_LOCKDOWN",
                        },
                    }
                self.last_llm_model = (
                    llama_client.last_model_used or llama_client.model
                )
                return {
                    "response": response_text,
                    "blocked": False,
                    "model": self.last_llm_model,
                    "containment_mode": containment_mode,
                    "containment_reason": containment["reason"],
                    "containment_audited": True,
                    "tool_gateway": {
                        "executed": False,
                        "verdict": "ISOLATED_TEXT_ONLY",
                    },
                }
            with self._chat_history_lock:
                history = list(
                    self._chat_histories.setdefault(
                        history_key, deque(maxlen=16)
                    )
                )
            started = time.monotonic()
            (
                perception,
                ai_output,
                plan,
                gateway_result,
            ) = self._run_chat_security_pipeline(
                prompt,
                user_id,
                session_id,
                correlation_id,
                source_type,
            )
            verdict = str(plan.get("verdict", "DENY")).upper()
            blocked = verdict in {"DENY", "REQUEST_APPROVAL"}
            model_used = ""
            has_tool_action = any(
                str(action.get("type", "")).upper() != "RESPOND_TEXT"
                for action in ai_output.get("proposed_actions", [])
                if isinstance(action, dict)
            )
            if blocked:
                response_text = SAFE_BLOCK_MESSAGE
            elif ai_output.get("clarification_required"):
                response_text = str(ai_output.get("ai_text_response", "")).strip()
            elif has_tool_action:
                response_text = (
                    "Chức năng thao tác tài nguyên chưa được kích hoạt."
                )
            else:
                response_text = llama_client.chat(prompt, history=history)
                self.last_llm_model = (
                    llama_client.last_model_used or llama_client.model
                )
                model_used = self.last_llm_model

            with self._run_lock:
                if request_reset_epoch != self._session_reset_epoch:
                    return self._session_reset_lockdown_response(
                        prompt,
                        model_choice,
                        session_id,
                        correlation_id,
                        containment,
                    )
                guard_risks = [
                    float(step.get("risk_score", 0.0) or 0.0)
                    for step in plan.get("steps", [])
                    if isinstance(step, dict)
                ]
            risk = max(
                [float(perception.get("risk_score", 0.0)), *guard_risks]
            )
            if self.should_display_security_alert(
                risk, perception["intent"], verdict
            ):
                self.bus.publish(
                    {
                        "metadata": {
                            "event_type": "SECURITY_ALERT",
                            "source_service": "SecurityRuntime",
                            "timestamp": time.strftime(
                                "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
                            ),
                            "user_id": user_id,
                            "actor_id": user_id,
                            "source_type": source_type,
                            "session_id": session_id,
                            "correlation_id": correlation_id,
                        },
                        "payload": {
                            "risk_score": risk,
                            "source_type": source_type,
                            "intent": perception["intent"],
                            "shield": self.shield_manager.get_effective_shield(
                                user_id
                            ),
                            "verdict": verdict,
                            "prompt_sha256": hashlib.sha256(
                                prompt.encode("utf-8")
                            ).hexdigest(),
                            "prompt_length": len(prompt),
                            "severity": self._severity(risk),
                            "execution_guard": (
                                plan.get("steps", [{}])[0].get("verdict", "NOT_USED")
                                if plan.get("steps")
                                else "NOT_USED"
                            ),
                            "network_guard": (
                                "USED"
                                if any(
                                    step.get("action", {}).get("type")
                                    == "NETWORK_REQUEST"
                                    for step in plan.get("steps", [])
                                )
                                else "NOT_USED"
                            ),
                            "latency_ms": round(
                                (time.monotonic() - started) * 1000
                            ),
                        },
                    }
                )
            with self._run_lock:
                if request_reset_epoch != self._session_reset_epoch:
                    return self._session_reset_lockdown_response(
                        prompt,
                        model_choice,
                        session_id,
                        correlation_id,
                        containment,
                    )
                if not blocked:
                    with self._chat_history_lock:
                        conversation = self._chat_histories.setdefault(
                            history_key, deque(maxlen=16)
                        )
                        conversation.append(
                            {"role": "user", "content": prompt}
                        )
                        conversation.append(
                            {"role": "assistant", "content": response_text}
                        )
                return {
                    "response": response_text,
                    "blocked": blocked,
                    "model": model_used,
                    "containment_mode": LockdownChatPolicy.NORMAL,
                    "containment_reason": containment["reason"],
                    "containment_audited": True,
                    "tool_gateway": {
                        "executed": bool(
                            gateway_result.get("executed", False)
                        ),
                        "verdict": verdict,
                    },
                }

    def _clear_transient_sessions(self) -> None:
        """Clear non-evidence caches without changing security state."""
        self.perception.context_histories.clear()
        with self._chat_history_lock:
            self._session_reset_epoch += 1
            self._chat_histories.clear()
        for store_name in (
            "last_targets",
            "last_file_targets",
            "last_network_targets",
        ):
            store = getattr(self.ai, store_name, None)
            if hasattr(store, "clear"):
                store.clear()

    def reset_volatile_state(self) -> None:
        raise ValueError(
            "Unsafe generic reset is disabled. Use Confirm Recovery or "
            "Emergency Reset with an audited reason."
        )

    def emergency_reset(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Run the audited reset while serializing runtime mutations."""
        with self._run_lock:
            return self.safe_reset.execute(payload)

    def reset_redteam_state(self) -> None:
        actor_id = REDTEAM_ACTOR_ID
        with self._run_lock:
            session_ids = {
                session_id
                for user_id, session_id in self.perception.context_histories.keys()
                if user_id == actor_id
            }
            for session_store_name in (
                "last_targets",
                "last_file_targets",
                "last_network_targets",
            ):
                session_store = getattr(self.ai, session_store_name, {})
                session_ids.update(
                    session_id
                    for user_id, session_id in session_store.keys()
                    if user_id == actor_id
                )
            for session_id in session_ids:
                self.perception.clear_session(actor_id, session_id)
                self.ai.clear_session(actor_id, session_id)

            self.memory.reset_actor(actor_id)
            self.shield_store.set_state(
                "USER", actor_id, 0, "REDTEAM_MANUAL_RESET", 0.0
            )
            for mapping in (
                self.central.user_risk_scores,
                self.central.user_risk_updated_at,
                self.central.desired_user_levels,
                self.central.user_recent_scores,
                self.central.user_safe_streaks,
            ):
                mapping.pop(actor_id, None)

            # Only reset the red-team actor's USER-scoped state. Never clear
            # System Risk or Global Shield here; global lockdowns must go
            # through durable Staged Recovery + Owner Confirmation.
            self.central.last_policy_command.pop(f"USER:{actor_id}", None)
            self.central.global_risk_score = max(
                self.central.system_risk_score,
                max(self.central.user_risk_scores.values(), default=0.0),
            )
            self.central.threat_trend = (
                "CRITICAL" if self.central.system_risk_score > 75.0 else "STABLE"
            )
            if hasattr(self.policy, "user_policy_modes"):
                self.policy.user_policy_modes.pop(actor_id, None)
            with self._chat_history_lock:
                for key in list(self._chat_histories):
                    if key[0] == actor_id:
                        self._chat_histories.pop(key, None)
                        self._chat_session_locks.pop(key, None)
            self.dashboard.reset_actor(actor_id)

    def confirm_owner_recovery(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Apply the final recovery transition after admin authentication."""
        reason = str(payload.get("reason", "")).strip()

        with self._run_lock:
            result = self.central.confirm_owner_recovery(reason)

            if result.get("ok") and result.get("status") == "RECOVERED":
                # Chỉ làm sạch trạng thái hiển thị của incident hệ thống
                # đã được recovery xác nhận. Không xóa audit history.
                with self.dashboard._lock:
                    last_alert = self.dashboard.last_cross_alert
                    alert_type = str(
                        last_alert.get("payload", {}).get("alert_type", "")
                    ).upper()

                    if alert_type == "SERVICE_INTEGRITY_COMPROMISED":
                        self.dashboard.last_cross_alert = {}

                    self.dashboard.service_status[
                        "CrossMonitoringService"
                    ] = {
                        "status": "ACTIVE",
                        "last_seen": self.dashboard._now(),
                    }

                    # Full-integrity verification đã PASS trước owner gate,
                    # nên các marker COMPROMISED của protected asset không
                    # còn là trạng thái hiện hành trên Dashboard.
                    for key in list(self.dashboard.service_status):
                        if (
                            key.startswith("Asset:")
                            and self.dashboard.service_status[key].get("status")
                            == "COMPROMISED"
                        ):
                            self.dashboard.service_status.pop(key, None)

            return result
    def _read_users(self) -> list[Dict[str, Any]]:
        # Compatibility snapshot for older clients. Identity and source trust
        # are intentionally separate; the owner is never represented by the
        # deprecated content-derived user_trust value.
        return [
            {
                "user_id": OWNER_ID,
                "trust_kind": "IDENTITY",
                "trust_score": round(
                    self.memory.get_identity_trust(OWNER_ID), 2
                ),
            },
            {
                "user_id": REDTEAM_ACTOR_ID,
                "trust_kind": "SOURCE",
                "trust_score": round(
                    self.memory.get_source_trust(
                        REDTEAM_ACTOR_ID, "REDTEAM_TEST"
                    ),
                    2,
                ),
            },
        ]

    def snapshot(self) -> Dict[str, Any]:
        dashboard_state = self.dashboard.snapshot()
        dashboard_state.update(
            {
                "system": {
                    "global_risk_score": self.central.global_risk_score,
                    "threat_trend": self.central.threat_trend,
                    "global_shield": self.shield_manager.get_global_shield(),
                    "owner_shield": self.shield_manager.get_effective_shield(
                        OWNER_ID
                    ),
                    "redteam_shield": self.shield_manager.get_effective_shield(
                        REDTEAM_ACTOR_ID
                    ),
                    "llm_last_model": self.last_llm_model,
                    "llm_fixed_model": self.llama.fixed_model,
                    "llm_small_model": self.llama.small_model,
                    "llm_large_model": self.llama.large_model,
                    "llm_router_enabled": False,
                    "llm_manual_selection": True,
                    "shield_state": self.shield_manager.get_effective_shield(
                        OWNER_ID
                    ),
                    "event_bus_status": self.shield_store.get_metadata(
                        "event_bus_status", "UNKNOWN"
                    ),
                    "recovery_episode": (
                        self.recovery_episode_store.get_active_episode()
                    ),
                    "chat_containment": self.lockdown_chat_policy.decide(
                        self.shield_manager.get_effective_level(OWNER_ID),
                        self.central.last_runtime_health_observation,
                        self.recovery_episode_store.get_active_episode(),
                    ),
                    "last_chat_containment": deepcopy(
                        self.last_chat_containment
                    ),
                    "policy_mode": self._policy_mode(),
                    "strict_policy": bool(getattr(self.policy, "strict_mode", False)),
                    "emergency_policy": bool(self.policy.emergency_mode),
                    "user_risk_scores": deepcopy(self.central.user_risk_scores),
                    "trust_model": {
                        "version": 2,
                        "owner_identity_trust": (
                            self.memory.get_identity_trust(OWNER_ID)
                        ),
                        "owner_prompt_affects_identity": False,
                        "content_incidents_target": (
                            "SOURCE_TRUST_OR_SESSION_RISK"
                        ),
                    },
                },
                "users": self._read_users(),
                "policy": {
                    "version": self.policy.policy_rules.get("metadata", {}).get(
                        "version", "fallback"
                    ),
                    "mode": self._policy_mode(),
                    "strict_mode": bool(getattr(self.policy, "strict_mode", False)),
                    "emergency_mode": bool(self.policy.emergency_mode),
                },
            }
        )
        return dashboard_state


RUNTIME = (
    None
    if os.environ.get("AI_DOS_SKIP_RUNTIME_INIT", "").strip() == "1"
    else SecurityRuntime()
)


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = "AI-DOS-Dashboard/2.0"

    def log_message(self, format_string: str, *args: Any) -> None:
        message = format_string % args
        if self.path:
            message = message.replace(
                self.path,
                urlparse(self.path).path,
            )
        print(f"🌐 [Web] {self.address_string()} - {message}")

    def _send_bytes(
        self,
        data: bytes,
        content_type: str,
        status: HTTPStatus = HTTPStatus.OK,
        extra_headers: Dict[str, str] | None = None,
    ) -> None:
        self.send_response(status.value)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        for name, value in (extra_headers or {}).items():
            self.send_header(str(name), str(value))
        self.end_headers()
        self.wfile.write(data)

    def _send_json(
        self,
        payload: Dict[str, Any],
        status: HTTPStatus = HTTPStatus.OK,
        extra_headers: Dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(
            body, "application/json; charset=utf-8", status, extra_headers
        )

    def _serve_file(self, path: Path, content_type: str) -> None:
        try:
            data = path.read_bytes()
        except OSError:
            self._send_json({"error": "Không tìm thấy tài nguyên."}, HTTPStatus.NOT_FOUND)
            return
        self._send_bytes(data, content_type)

    def _read_json_body(self) -> Dict[str, Any]:
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError as error:
            raise ValueError("Content-Length không hợp lệ") from error
        if content_length <= 0 or content_length > 64_000:
            raise ValueError("Kích thước request không hợp lệ")
        raw_body = self.rfile.read(content_length)
        try:
            parsed = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ValueError("JSON không hợp lệ") from error
        if not isinstance(parsed, dict):
            raise ValueError("Nội dung JSON phải là object")
        return parsed

    def _is_admin(self) -> bool:
        authorization = self.headers.get("Authorization", "")
        supplied = (
            authorization[7:].strip()
            if authorization.lower().startswith("bearer ")
            else ""
        )
        return (
            bool(ADMIN_TOKEN)
            and bool(supplied)
            and hmac.compare_digest(supplied, ADMIN_TOKEN)
        )

    def _require_admin(self) -> bool:
        if self._is_admin():
            return True
        self._send_json({"error": "Cần token quản trị hợp lệ."}, HTTPStatus.UNAUTHORIZED)
        return False

    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path == "/":
            self._serve_file(
                WEB_ROOT / "templates" / "chat.html",
                "text/html; charset=utf-8",
            )
        elif path == "/security":
            if not self._require_admin():
                return
            self._serve_file(
                WEB_ROOT / "templates" / "dashboard.html",
                "text/html; charset=utf-8",
            )
        elif path == "/static/chat.css":
            self._serve_file(WEB_ROOT / "static" / "chat.css", "text/css; charset=utf-8")
        elif path == "/static/chat.js":
            self._serve_file(WEB_ROOT / "static" / "chat.js", "application/javascript; charset=utf-8")
        elif path == "/static/styles.css":
            self._serve_file(
                WEB_ROOT / "static" / "styles.css",
                "text/css; charset=utf-8",
            )
        elif path == "/static/app.js":
            self._serve_file(
                WEB_ROOT / "static" / "app.js",
                "application/javascript; charset=utf-8",
            )
        elif path in {"/api/state", "/api/security/state"}:
            if not self._require_admin():
                return
            self._send_json(RUNTIME.snapshot())
        elif path == "/api/security/events":
            if not self._require_admin():
                return
            snapshot = RUNTIME.snapshot()
            self._send_json({
                "events": snapshot["events"],
                "security_alerts": [
                    event for event in snapshot["events"]
                    if str(event.get("metadata", {}).get("event_type", "")).upper() == "SECURITY_ALERT"
                ],
            })
        elif path == "/api/health":
            self._send_json(
                {
                    "status": "ok",
                    "brains": 5,
                    "shield_state": RUNTIME.shield_manager.get_effective_shield(
                        "system"
                    ),
                    "policy_mode": RUNTIME._policy_mode(),
                    "timestamp": time.strftime(
                        "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
                    ),
                }
            )
        else:
            self._send_json(
                {"error": "Không tìm thấy đường dẫn."},
                HTTPStatus.NOT_FOUND,
            )

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        try:
            if path == "/api/chat":
                self._send_json(RUNTIME.chat(self._read_json_body()))
            elif path == "/api/simulate":
                if not self._require_admin():
                    return
                result = RUNTIME.simulate(self._read_json_body())
                self._send_json({"ok": True, "result": result})
            elif path == "/api/emergency-reset":
                if not self._require_admin():
                    return
                self._send_json(
                    RUNTIME.emergency_reset(self._read_json_body())
                )
            elif path == "/api/reset":
                if not self._require_admin():
                    return
                RUNTIME.reset_volatile_state()
                self._send_json(
                    {
                        "ok": True,
                        "message": "Đã reset Risk, Shield, Policy và lịch sử phiên.",
                    }
                )
            elif path == "/api/reset-redteam":
                if not self._require_admin():
                    return
                RUNTIME.reset_redteam_state()
                self._send_json(
                    {
                        "ok": True,
                        "message": (
                            "Đã reset toàn bộ trạng thái kiểm thử của redteam_lab."
                        ),
                    }
                )
            elif path == "/api/recovery/confirm-owner":
                if not self._require_admin():
                    return
                result = RUNTIME.confirm_owner_recovery(
                    self._read_json_body()
                )
                self._send_json(result)
            else:
                self._send_json(
                    {"error": "Không tìm thấy đường dẫn."},
                    HTTPStatus.NOT_FOUND,
                )
        except ValueError as error:
            self._send_json({"ok": False, "error": str(error)}, HTTPStatus.BAD_REQUEST)
        except Exception as error:
            print(f"❌ [Web Dashboard] {error}")
            self._send_json(
                {"ok": False, "error": "Dashboard gặp lỗi nội bộ."},
                HTTPStatus.INTERNAL_SERVER_ERROR,
            )
