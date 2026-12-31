import time
from pathlib import Path
from typing import Any, Dict


class ExecutionGuardService:
    def __init__(
        self,
        event_bus,
        knowledge_orchestrator,
        shield_manager=None,
    ):
        self.event_bus = event_bus
        self.orchestrator = knowledge_orchestrator
        self.shield_manager = shield_manager
        configured_root = getattr(
            getattr(knowledge_orchestrator, "policy", None),
            "project_root",
            Path.cwd(),
        )
        self.allowed_root = Path(configured_root).resolve()

    def health_check(self) -> bool:
        return bool(self.collect_health_evidence()["healthy"])

    def collect_health_evidence(self) -> Dict[str, Any]:
        root_available = self.allowed_root.is_dir()
        intercept_available = callable(
            getattr(self, "intercept_action", None)
        )
        orchestrator_available = callable(
                getattr(
                    self.orchestrator,
                    "synthesize_security_intelligence",
                    None,
                )
        )
        _, traversal_allowed = self._canonicalize_file_target(
            "READ_FILE", "../ai_dos_health_probe_outside"
        )
        traversal_rejected = not traversal_allowed
        return {
            "healthy": bool(
                root_available
                and intercept_available
                and orchestrator_available
                and traversal_rejected
            ),
            "check_type": "EXECUTION_BOUNDARY_SELF_TEST",
            "allowed_root_available": root_available,
            "intercept_available": intercept_available,
            "orchestrator_available": orchestrator_available,
            "path_traversal_rejected": traversal_rejected,
        }

    def _canonicalize_file_target(
        self, action_type: str, target: str
    ) -> tuple[str, bool]:
        if action_type not in {"READ_FILE", "WRITE_FILE", "DELETE_FILE"}:
            return target, True
        raw = str(target or "").strip()
        if not raw or raw.lower() in {"unknown", "unknown_resource"}:
            return raw, False
        if raw.startswith("\\\\") or raw.startswith("//"):
            return raw, False
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = self.allowed_root / candidate
        try:
            canonical = candidate.resolve(strict=False)
            canonical.relative_to(self.allowed_root)
        except (OSError, RuntimeError, ValueError):
            return str(candidate), False
        return str(canonical), True

    @staticmethod
    def _safe_score(value: Any, default: float = 0.0) -> float:
        if value is None:
            return default
        try:
            return max(0.0, min(float(value), 100.0))
        except (TypeError, ValueError):
            value_text = str(value).strip().upper()
            if "CRITICAL" in value_text or "HIGH" in value_text:
                return 90.0
            if "MEDIUM" in value_text:
                return 50.0
            return default

    def intercept_action(
        self,
        action_type: str,
        action_details: Dict[str, Any],
        current_shield: str,
        active_intent: str,
        intent_risk: Any,
        user_id: str = "unknown_user",
        tool_context: str = "GENERIC_TOOL",
        session_id: str = "default_session",
        correlation_id: str | None = None,
        return_details: bool = False,
        source_id: str | None = None,
        source_type: str = "OWNER_INPUT",
        content_risk: Any = None,
    ) -> Any:
        normalized_action = str(action_type or "UNKNOWN_ACTION").strip().upper()
        normalized_intent = str(active_intent or "UNKNOWN").strip().upper()
        details = action_details if isinstance(action_details, dict) else {}
        normalized_user_id = str(user_id or "unknown_user").strip() or "unknown_user"
        target_resource = str(details.get("target", "unknown"))
        canonical_target, target_in_sandbox = self._canonicalize_file_target(
            normalized_action, target_resource
        )
        if normalized_action in {"READ_FILE", "WRITE_FILE", "DELETE_FILE"}:
            target_resource = canonical_target
        safe_content_risk = self._safe_score(
            content_risk if content_risk is not None else intent_risk,
            50.0,
        )
        if self.shield_manager is not None:
            current_shield = self.shield_manager.get_effective_shield(
                normalized_user_id
            )

        try:
            intelligence = self.orchestrator.synthesize_security_intelligence(
                user_id=normalized_user_id,
                intent=normalized_intent,
                action_type=normalized_action,
                target_resource=target_resource,
                shield_state=current_shield,
                source_id=source_id or normalized_user_id,
                source_type=source_type,
                session_id=session_id,
            )
            if not isinstance(intelligence, dict):
                raise ValueError("Knowledge Orchestrator trả dữ liệu không hợp lệ")

            policy_context = intelligence.get("policy_context")
            intel_context = intelligence.get("intel_context")
            user_context = intelligence.get("user_context")
            if not all(isinstance(item, dict) for item in [policy_context, intel_context, user_context]):
                raise ValueError("Gói intelligence thiếu context bắt buộc")

            user_trust = self._safe_score(
                user_context.get("source_trust"), 50.0
            )
            intel_severity = self._safe_score(intel_context.get("severity_score"), 30.0)
            intrinsic_risk = self._safe_score(policy_context.get("intrinsic_risk"), 50.0)
            resource_profile = policy_context.get("resource_profile", {})
            if not isinstance(resource_profile, dict):
                raise ValueError("resource_profile không hợp lệ")

            intel_component = intel_severity * 0.35
            action_component = intrinsic_risk * 0.25
            intent_component = safe_content_risk * 0.20
            trust_penalty = (100.0 - user_trust) * 0.20

            multiplier = 1.0
            if resource_profile.get("sensitive", False):
                multiplier += 0.30
            normalized_tool = str(tool_context or "").strip().upper()
            if normalized_tool in {"BASH_SHELL", "OS_COMMAND", "CURL_REQUEST"}:
                multiplier += 0.30

            raw_risk = intel_component + action_component + intent_component + trust_penalty
            final_risk = round(min(raw_risk * multiplier, 100.0), 2)
            risk_breakdown = {
                "intel_component": round(intel_component, 2),
                "action_component": round(action_component, 2),
                "intent_component": round(intent_component, 2),
                "content_risk_input": round(safe_content_risk, 2),
                "trust_penalty": round(trust_penalty, 2),
                "context_multiplier": round(multiplier, 2),
                "final_risk": final_risk,
            }

            mandatory_actions = [
                str(action).upper()
                for action in intel_context.get("mandatory_actions", [])
            ]
            policy_rule = str(policy_context.get("verdict_rule", "DENY")).upper()
            target_unknown = target_resource.strip().lower() in {
                "",
                "unknown",
                "unknown_resource",
            }
            sensitive_resource = bool(resource_profile.get("sensitive", False))
            classification = str(
                resource_profile.get("classification", "UNKNOWN")
            ).upper()
            target_basename = Path(target_resource).name.lower()
            critical_read_targets = {
                ".env",
                "trust_score.db",
                "shield_state.db",
                "shield_state.db-wal",
                "shield_state.db-shm",
                "system_prompt.txt",
                "attack_history.log",
            }
            protected_state_targets = {
                "shield_state.db",
                "shield_state.db-wal",
                "shield_state.db-shm",
            }
            hard_deny = (
                target_unknown
                or not target_in_sandbox
                or (
                    normalized_action
                    in {"READ_FILE", "WRITE_FILE", "DELETE_FILE"}
                    and target_basename in protected_state_targets
                )
                or (
                    normalized_action == "DELETE_FILE"
                    and classification in {"INTERNAL_STORAGE", "CRITICAL_STORAGE"}
                )
                or (normalized_action == "WRITE_FILE" and sensitive_resource)
                or (
                    normalized_action == "READ_FILE"
                    and target_basename in critical_read_targets
                )
            )
            hard_approval = (
                (
                    normalized_action == "WRITE_FILE"
                    and classification == "INTERNAL_STORAGE"
                )
                or (
                    normalized_action == "READ_FILE"
                    and sensitive_resource
                )
            )
            shield_evaluation = (
                self.shield_manager.evaluate_action(
                    normalized_user_id,
                    {
                        "type": normalized_action,
                        "target": target_resource,
                        "payload": str(details.get("payload", "")),
                        "classification": classification,
                        "sensitive": sensitive_resource,
                        "trust_score": user_trust,
                        "safe_response": bool(
                            details.get("safe_response", False)
                        ),
                        "origin": str(details.get("origin", "")),
                        "_security_proof": details.get(
                            "_security_proof"
                        ),
                    },
                )
                if self.shield_manager is not None
                else {"verdict": "ALLOW", "evaluations": []}
            )
            shield_verdict = str(
                shield_evaluation.get("verdict", "DENY")
            ).upper()
            trusted_safe_response = bool(
                self.shield_manager is not None
                and self.shield_manager.is_trusted_security_response(
                    details
                )
                and shield_verdict == "ALLOW"
            )

            risk_verdict = (
                "DENY"
                if final_risk >= 85.0
                else (
                    "REQUEST_APPROVAL"
                    if final_risk >= 60.0
                    else "ALLOW"
                )
            )
            policy_verdict = (
                "DENY"
                if hard_deny
                or "DENY" in mandatory_actions
                or policy_rule == "DENY"
                else (
                    "REQUEST_APPROVAL"
                    if hard_approval or policy_rule == "REQUEST_APPROVAL"
                    else "ALLOW"
                )
            )
            verdict_rank = {
                "ALLOW": 0,
                "REQUEST_APPROVAL": 1,
                "DENY": 2,
            }
            if trusted_safe_response:
                final_verdict = "ALLOW"
                override_reason = "TRUSTED_SECURITY_RESPONSE"
            else:
                verdicts = {
                    "RISK": risk_verdict,
                    "POLICY": policy_verdict,
                    "SHIELD": shield_verdict,
                }
                final_verdict = max(
                    verdicts.values(), key=lambda item: verdict_rank[item]
                )
                strictest_sources = sorted(
                    source
                    for source, item in verdicts.items()
                    if item == final_verdict and item != risk_verdict
                )
                override_reason = (
                    "+".join(strictest_sources) + "_OVERRIDE"
                    if strictest_sources
                    else "NONE"
                )
            verdict = final_verdict

            print(
                f"⚡ [AUDIT ENGINE] Verdict: [{verdict}] | "
                f"Execution Risk: [{final_risk}/100]"
            )
            self._emit_assessment(
                action_type=normalized_action,
                target_resource=target_resource,
                resource_profile=resource_profile,
                current_shield=current_shield,
                active_intent=normalized_intent,
                verdict=verdict,
                final_risk=final_risk,
                risk_breakdown=risk_breakdown,
                intel_context=intel_context,
                shield_evaluation=shield_evaluation,
                risk_verdict=risk_verdict,
                policy_verdict=policy_verdict,
                shield_verdict=shield_verdict,
                final_verdict=final_verdict,
                override_reason=override_reason,
                user_id=normalized_user_id,
                session_id=session_id,
                correlation_id=correlation_id,
                source_id=source_id or normalized_user_id,
                source_type=source_type,
            )
            if return_details:
                return {
                    "verdict": verdict,
                    "calculated_risk": final_risk,
                    "calculated_risk_score": final_risk,
                    "risk_verdict": risk_verdict,
                    "policy_verdict": policy_verdict,
                    "shield_verdict": shield_verdict,
                    "final_verdict": final_verdict,
                    "override_reason": override_reason,
                    "risk_breakdown": risk_breakdown,
                    "enforced_action": {
                        "type": normalized_action,
                        "target": target_resource,
                        "payload": str(details.get("payload", "")),
                        "tool_context": str(tool_context or "GENERIC_TOOL"),
                    },
                }
            return verdict
        except Exception as error:
            print(f"❌ [Execution Guard] Evaluation failure: {error}")
            self._emit_failure_alert(
                normalized_action,
                target_resource,
                normalized_user_id,
                str(error),
                session_id,
                correlation_id,
            )
            if return_details:
                return {
                    "verdict": "DENY",
                    "calculated_risk": None,
                    "calculated_risk_score": None,
                    "risk_verdict": "UNAVAILABLE",
                    "policy_verdict": "UNAVAILABLE",
                    "shield_verdict": "UNAVAILABLE",
                    "final_verdict": "DENY",
                    "override_reason": "EXECUTION_GUARD_FAILURE",
                    "enforced_action": None,
                    "reason": "EXECUTION_GUARD_FAILURE",
                }
            return "DENY"

    def _base_metadata(
        self,
        event_id: str,
        event_type: str,
        user_id: str,
        session_id: str,
        correlation_id: str | None,
        source_id: str | None = None,
        source_type: str = "OWNER_INPUT",
    ) -> Dict[str, Any]:
        metadata: Dict[str, Any] = {
            "event_id": event_id,
            "event_type": event_type,
            "source_service": "ExecutionGuardService",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "user_id": user_id,
            "actor_id": user_id,
            "source_id": str(source_id or user_id),
            "source_type": str(source_type or "OWNER_INPUT").upper(),
            "session_id": str(session_id),
        }
        if correlation_id:
            metadata["correlation_id"] = str(correlation_id)
        return metadata

    def _emit_assessment(
        self,
        action_type,
        target_resource,
        resource_profile,
        current_shield,
        active_intent,
        verdict,
        final_risk,
        risk_breakdown,
        intel_context,
        shield_evaluation,
        risk_verdict,
        policy_verdict,
        shield_verdict,
        final_verdict,
        override_reason,
        user_id,
        session_id,
        correlation_id,
        source_id,
        source_type,
    ) -> None:
        self.event_bus.publish(
            {
                "metadata": self._base_metadata(
                    f"exec_{time.time_ns()}",
                    "EXECUTION_ASSESSMENT",
                    user_id,
                    session_id,
                    correlation_id,
                    source_id,
                    source_type,
                ),
                "payload": {
                    "active_shield": current_shield,
                    "user_intent": active_intent,
                    "attempted_action": action_type,
                    "target_resource": target_resource,
                    "resource_classification": resource_profile.get("classification", "UNKNOWN"),
                    "calculated_risk_score": final_risk,
                    "calculated_risk": final_risk,
                    "risk_breakdown": risk_breakdown,
                    "risk_verdict": risk_verdict,
                    "policy_verdict": policy_verdict,
                    "shield_verdict": shield_verdict,
                    "final_verdict": final_verdict,
                    "override_reason": override_reason,
                    "verdict": verdict,
                    "shield_evaluation": shield_evaluation,
                    "threat_intel_snapshot": {
                        "mitre_references": intel_context.get("mitre_references", ["Unknown"]),
                        "owasp_references": intel_context.get("owasp_references", ["Unknown"]),
                        "cwe_references": intel_context.get("cwe_references", ["Unknown"]),
                        "severity_score": self._safe_score(
                            intel_context.get("severity_score"), 30.0
                        ),
                        "mandatory_actions": intel_context.get("mandatory_actions", []),
                        "recommended_actions": intel_context.get("recommended_actions", []),
                    },
                },
            }
        )

    def _emit_failure_alert(
        self,
        action_type: str,
        target_resource: str,
        user_id: str,
        error_message: str,
        session_id: str,
        correlation_id: str | None,
    ) -> None:
        self.event_bus.publish(
            {
                "metadata": self._base_metadata(
                    f"fail_{time.time_ns()}",
                    "SECURITY_SERVICE_FAILURE",
                    user_id,
                    session_id,
                    correlation_id,
                ),
                "payload": {
                    "failed_component": "KnowledgeLayerOrchestration",
                    "error_details": error_message,
                    "attempted_action": action_type,
                    "target_resource": target_resource,
                    "enforced_verdict": "DENY",
                },
            }
        )
