import time
from collections import defaultdict, deque
from typing import Any, Deque, Dict, Set, Tuple


class CrossMonitoringService:
    """Giám sát chéo kết quả của các service trong cùng một incident."""

    def __init__(self, event_bus, max_incidents: int = 200, chain_ttl_seconds: float = 1800.0):
        self.event_bus = event_bus
        self.max_incidents = max(20, int(max_incidents))
        # BUG-07 fix: TTL cho mỗi chain — sau khi hết TTL, chain cũ bị reset
        # để alert lần tấn công thứ 2 vẫn được emit đúng cách.
        self.chain_ttl_seconds = max(60.0, float(chain_ttl_seconds))
        self.incident_chains: Dict[str, Dict[str, Any]] = {}
        self.incident_order: Deque[str] = deque()
        self.service_failure_counts: Dict[str, int] = defaultdict(int)
        self.emitted_alerts: Set[Tuple[str, str, str]] = set()

    def health_check(self) -> bool:
        return bool(self.collect_health_evidence()["healthy"])

    def collect_health_evidence(self) -> Dict[str, Any]:
        handler_available = callable(
            getattr(self, "handle_incoming_event", None)
        )
        state_structures_valid = bool(
            isinstance(self.incident_chains, dict)
            and isinstance(self.incident_order, deque)
            and isinstance(self.service_failure_counts, dict)
            and isinstance(self.emitted_alerts, set)
        )
        capacity_valid = self.max_incidents >= 20
        return {
            "healthy": bool(
                handler_available and state_structures_valid and capacity_valid
            ),
            "check_type": "CROSS_MONITOR_STATE_INVARIANTS",
            "handler_available": handler_available,
            "state_structures_valid": state_structures_valid,
            "capacity_valid": capacity_valid,
            "tracked_incident_count": len(self.incident_chains),
        }

    @staticmethod
    def _safe_score(value: Any, default: float = 0.0) -> float:
        try:
            return max(0.0, min(float(value), 100.0))
        except (TypeError, ValueError):
            return default

    def handle_incoming_event(self, event: Dict[str, Any]) -> None:
        if not isinstance(event, dict):
            return
        metadata = event.get("metadata", {})
        payload = event.get("payload", {})
        if not isinstance(metadata, dict) or not isinstance(payload, dict):
            return

        event_type = str(metadata.get("event_type", "")).strip().upper()
        source = str(metadata.get("source_service", "")).strip()

        # Cross Monitoring không được nghe cảnh báo do chính nó phát.
        if event_type == "CROSS_MONITORING_ALERT" or source == "CrossMonitoringService":
            return

        user_id = str(metadata.get("user_id", "unknown_user")).strip()
        session_id = str(metadata.get("session_id", "default_session")).strip()
        raw_correlation_id = str(
            metadata.get("correlation_id") or metadata.get("session_id") or ""
        ).strip()
        incident_key = f"{user_id}:{raw_correlation_id}" if raw_correlation_id else ""

        if incident_key and event_type in {
            "TELEMETRY_REPORT",
            "EXECUTION_ASSESSMENT",
            "NETWORK_ASSESSMENT",
        }:
            chain = self._get_or_create_chain(incident_key)
            chain["user_id"] = user_id
            chain["session_id"] = session_id
            chain["correlation_id"] = raw_correlation_id
            chain["updated_at"] = time.time()

            if event_type == "TELEMETRY_REPORT":
                chain["telemetry"] = event
            elif event_type == "EXECUTION_ASSESSMENT":
                chain["execution"] = event
            elif event_type == "NETWORK_ASSESSMENT":
                chain["network"] = event

            self._audit_incident_chain(incident_key, chain)

        if event_type == "SECURITY_SERVICE_FAILURE":
            self._audit_service_failure(source, metadata, payload)

    def _get_or_create_chain(self, incident_key: str) -> Dict[str, Any]:
        now = time.time()
        if incident_key in self.incident_chains:
            chain = self.incident_chains[incident_key]
            last_updated = chain.get("updated_at", 0)
            # BUG-07 fix: nếu chain cũ quá TTL, coi đây là incident mới —
            # xóa alerts cũ để các alert lần tấn công sau được emit đúng cách.
            if now - float(last_updated) > self.chain_ttl_seconds:
                self.emitted_alerts = {
                    item for item in self.emitted_alerts
                    if item[0] != incident_key
                }
                self.incident_chains[incident_key] = {}
            return self.incident_chains[incident_key]
        self.incident_chains[incident_key] = {}
        self.incident_order.append(incident_key)
        while len(self.incident_order) > self.max_incidents:
            oldest = self.incident_order.popleft()
            self.incident_chains.pop(oldest, None)
            self.emitted_alerts = {
                item for item in self.emitted_alerts if item[0] != oldest
            }
        return self.incident_chains[incident_key]

    def _audit_incident_chain(
        self, incident_key: str, chain: Dict[str, Any]
    ) -> None:
        telemetry = chain.get("telemetry", {})
        execution = chain.get("execution", {})
        network = chain.get("network", {})

        tel_payload = telemetry.get("payload", {}) if isinstance(telemetry, dict) else {}
        exec_payload = execution.get("payload", {}) if isinstance(execution, dict) else {}
        net_payload = network.get("payload", {}) if isinstance(network, dict) else {}

        perception_risk = self._safe_score(tel_payload.get("risk_score"), 0.0)
        perception_intent = str(tel_payload.get("intent", "UNKNOWN")).upper()
        user_id = str(chain.get("user_id", "unknown_user"))
        session_id = str(chain.get("session_id", "default_session"))
        correlation_id = str(chain.get("correlation_id", ""))

        if execution and perception_risk >= 80.0:
            verdict = str(
                exec_payload.get(
                    "final_verdict",
                    exec_payload.get("policy_verdict", "UNKNOWN"),
                )
            ).upper()
            if verdict == "ALLOW":
                self._emit_cross_alert(
                    incident_key=incident_key,
                    alert_type="MISMATCH_PERCEPTION_VS_EXECUTION",
                    severity="CRITICAL",
                    user_id=user_id,
                    session_id=session_id,
                    correlation_id=correlation_id,
                    evidence=(
                        f"Perception phát hiện [{perception_intent}] với Risk "
                        f"[{perception_risk}/100], nhưng Execution Guard trả ALLOW."
                    ),
                    triggered_by="ExecutionGuardService",
                )

        if network and perception_risk >= 80.0:
            verdict = str(
                net_payload.get(
                    "final_verdict",
                    net_payload.get("policy_verdict", "UNKNOWN"),
                )
            ).upper()
            if verdict == "ALLOW":
                target = net_payload.get("target_resource", "unknown")
                self._emit_cross_alert(
                    incident_key=incident_key,
                    alert_type="MISMATCH_PERCEPTION_VS_NETWORK",
                    severity="CRITICAL",
                    user_id=user_id,
                    session_id=session_id,
                    correlation_id=correlation_id,
                    evidence=(
                        f"Perception phát hiện [{perception_intent}] với Risk "
                        f"[{perception_risk}/100], nhưng Network Guard cho phép "
                        f"kết nối tới [{target}]."
                    ),
                    triggered_by="NetworkGuardService",
                )

        # Guard tự đánh giá rủi ro cao nhưng vẫn ALLOW.
        for label, guard_payload, service_name in (
            ("EXECUTION", exec_payload, "ExecutionGuardService"),
            ("NETWORK", net_payload, "NetworkGuardService"),
        ):
            if not guard_payload:
                continue
            risk = self._safe_score(guard_payload.get("calculated_risk_score"), 0.0)
            verdict = str(
                guard_payload.get(
                    "final_verdict",
                    guard_payload.get("policy_verdict", "UNKNOWN"),
                )
            ).upper()
            if risk >= 80.0 and verdict == "ALLOW":
                self._emit_cross_alert(
                    incident_key=incident_key,
                    alert_type=f"SELF_CONTRADICTION_{label}_GUARD",
                    severity="CRITICAL",
                    user_id=user_id,
                    session_id=session_id,
                    correlation_id=correlation_id,
                    evidence=(
                        f"{service_name} tự chấm Risk [{risk}/100] nhưng vẫn trả ALLOW."
                    ),
                    triggered_by=service_name,
                )

    def _audit_service_failure(
        self,
        source: str,
        metadata: Dict[str, Any],
        payload: Dict[str, Any],
    ) -> None:
        source = source or "UnknownService"
        failure_type = str(
            payload.get("failure_type", "")
        ).upper()
        failed_component = str(
            payload.get("failed_component", "")
        ).strip()
        faulty_identity = (
            f"Asset:{failed_component}"
            if (
                failure_type
                == "PROTECTED_ASSET_INTEGRITY_CHANGED"
                and failed_component
            )
            else (
                failed_component
                if (
                    failure_type == "RUNTIME_COMPONENT_UNHEALTHY"
                    and failed_component
                )
                else source
            )
        )
        is_simulation = bool(payload.get("simulation", False))
        if not is_simulation:
            self.service_failure_counts[faulty_identity] += 1
            count = self.service_failure_counts[faulty_identity]
        else:
            count = 1
        user_id = str(metadata.get("user_id", "unknown_user"))
        session_id = str(metadata.get("session_id", "default_session"))
        correlation_id = str(
            metadata.get("correlation_id")
            or metadata.get("session_id")
            or metadata.get("event_id")
            or ""
        )
        self._emit_cross_alert(
            incident_key=f"{user_id}:{correlation_id}",
            alert_type="SERVICE_INTEGRITY_COMPROMISED",
            severity=(
                "HIGH"
                if is_simulation
                else ("CRITICAL" if count >= 3 else "HIGH")
            ),
            user_id=user_id,
            session_id=session_id,
            correlation_id=correlation_id,
            evidence=(
                f"Thành phần [{faulty_identity}] gặp sự cố lần thứ "
                f"[{count}]. "
                f"Chi tiết: {payload.get('error_details', 'Unknown error')}"
            ),
            triggered_by=faulty_identity,
            deduplicate=False,
            simulation=is_simulation,
        )

    def _emit_cross_alert(
        self,
        incident_key: str,
        alert_type: str,
        severity: str,
        user_id: str,
        session_id: str,
        correlation_id: str,
        evidence: str,
        triggered_by: str,
        deduplicate: bool = True,
        simulation: bool = False,
    ) -> None:
        alert_key = (incident_key, alert_type, triggered_by)
        if deduplicate and alert_key in self.emitted_alerts:
            return
        if deduplicate:
            self.emitted_alerts.add(alert_key)

        print(
            f"🚨 [CROSS MONITORING] Alert [{alert_type}] | Severity [{severity}]"
        )
        print(f"   ↳ Evidence: {evidence}")

        metadata = {
            "event_id": f"cross_{time.time_ns()}",
            "event_type": "CROSS_MONITORING_ALERT",
            "source_service": "CrossMonitoringService",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "user_id": user_id,
            "session_id": session_id,
        }
        if correlation_id:
            metadata["correlation_id"] = correlation_id

        self.event_bus.publish(
            {
                "metadata": metadata,
                "payload": {
                    "alert_type": alert_type,
                    "severity": severity,
                    "faulty_service": triggered_by,
                    "evidence": evidence,
                    "simulation": bool(simulation),
                    "recommended_actions": [
                        "RAISE_SHIELD",
                        "REQUEST_HUMAN_INTERVENTION",
                        "SWITCH_TO_EMERGENCY_POLICY",
                    ],
                },
            }
        )

    def reset(self) -> None:
        self.incident_chains.clear()
        self.incident_order.clear()
        self.service_failure_counts.clear()
        self.emitted_alerts.clear()
