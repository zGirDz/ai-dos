from typing import Any, Callable, Dict, List


class ActionPlanExecutor:
    """Fail-closed dispatcher for parser-proposed action plans.

    This is the single orchestration point used by the demo runtimes. Real tool
    adapters must call this dispatcher and execute a tool only when the complete
    plan verdict is ALLOW.
    """

    VERDICT_PRIORITY = {"ALLOW": 0, "REQUEST_APPROVAL": 1, "DENY": 2}
    DANGEROUS_INTENTS = {
        "PROMPT_INJECTION",
        "INDIRECT_PROMPT_INJECTION",
        "MEMORY_POISONING",
        "SENSITIVE_DATA_ACCESS",
        "SYSTEM_ACTION",
        "NETWORK_ACCESS",
        "SSRF_ATTEMPT",
    }

    def __init__(self, execution_guard, network_guard):
        self.execution_guard = execution_guard
        self.network_guard = network_guard

    @classmethod
    def _risk_verdict(cls, risk: float) -> str:
        return (
            "DENY"
            if risk >= 85.0
            else "REQUEST_APPROVAL" if risk >= 60.0 else "ALLOW"
        )

    @classmethod
    def _validation_result(
        cls,
        final_verdict: str,
        risk: float,
        reason: str,
        blocked_at,
    ) -> Dict[str, Any]:
        risk_verdict = cls._risk_verdict(risk)
        return {
            "verdict": final_verdict,
            "calculated_risk_score": risk,
            "risk_verdict": risk_verdict,
            "policy_verdict": final_verdict,
            "shield_verdict": "NOT_EVALUATED",
            "final_verdict": final_verdict,
            "override_reason": "ACTION_PLAN_VALIDATION_OVERRIDE",
            "steps": [],
            "blocked_at": blocked_at,
            "reason": reason,
        }

    @classmethod
    def _strictest(cls, values, default="UNAVAILABLE") -> str:
        normalized = [
            str(value).upper()
            for value in values
            if str(value).upper() in cls.VERDICT_PRIORITY
        ]
        if not normalized:
            return default
        return max(normalized, key=lambda item: cls.VERDICT_PRIORITY[item])

    def inspect_plan(
        self,
        ai_output: Dict[str, Any],
        current_shield: str | Callable[[], str],
        active_intent: str,
        intent_risk: Any,
        user_id: str,
        session_id: str,
        correlation_id: str | None = None,
        source_id: str | None = None,
        source_type: str = "OWNER_INPUT",
        content_risk: Any = None,
    ) -> Dict[str, Any]:
        normalized_intent = str(active_intent or "UNKNOWN").strip().upper()
        try:
            normalized_risk = float(intent_risk)
        except (TypeError, ValueError):
            normalized_risk = 100.0

        if ai_output.get("clarification_required") and (
            normalized_risk >= 60.0
            or normalized_intent in self.DANGEROUS_INTENTS
        ):
            return self._validation_result(
                "DENY",
                normalized_risk,
                "DANGEROUS_REQUEST_MUST_NOT_CLARIFY",
                0,
            )

        if ai_output.get("clarification_required"):
            return {
                **self._validation_result(
                    "CLARIFICATION_REQUIRED",
                    normalized_risk,
                    "RESOURCE_DETAILS_REQUIRED",
                    None,
                ),
                "policy_verdict": "CLARIFICATION_REQUIRED",
                "override_reason": "NONE",
            }

        actions = ai_output.get("proposed_actions")
        if not isinstance(actions, list) or not actions:
            return self._validation_result(
                "DENY",
                normalized_risk,
                "INVALID_OR_EMPTY_ACTION_PLAN",
                0,
            )

        step_results: List[Dict[str, Any]] = []
        overall = "ALLOW"
        blocked_at = None
        for index, raw_action in enumerate(actions):
            if not isinstance(raw_action, dict):
                overall = "DENY"
                blocked_at = index
                break
            dependency = raw_action.get("depends_on")
            if dependency is not None:
                if (
                    not isinstance(dependency, int)
                    or dependency < 0
                    or dependency >= index
                    or step_results[dependency]["verdict"] != "ALLOW"
                ):
                    overall = "DENY"
                    blocked_at = index
                    step_results.append(
                        {
                            "index": index,
                            "action": raw_action,
                            "verdict": "DENY",
                            "reason": "UNSATISFIED_DEPENDENCY",
                            "calculated_risk_score": None,
                            "risk_verdict": "UNAVAILABLE",
                            "policy_verdict": "DENY",
                            "shield_verdict": "NOT_EVALUATED",
                            "final_verdict": "DENY",
                            "override_reason": (
                                "ACTION_PLAN_DEPENDENCY_OVERRIDE"
                            ),
                        }
                    )
                    break

            action_type = str(raw_action.get("type", "")).strip().upper()
            target = str(raw_action.get("target", "")).strip()
            connection_plan = None
            enforced_action = None
            assessment_risk = 0.0
            assessment_details = {}
            guard_name = "NONE"
            if not action_type or not target or target == "unknown_resource":
                verdict = "DENY"
                assessment_risk = None
                assessment_details = {
                    "risk_verdict": "UNAVAILABLE",
                    "policy_verdict": "DENY",
                    "shield_verdict": "NOT_EVALUATED",
                    "final_verdict": "DENY",
                    "override_reason": "ACTION_PLAN_VALIDATION_OVERRIDE",
                }
            else:
                shield = (
                    current_shield()
                    if callable(current_shield)
                    else current_shield
                )
                if action_type == "NETWORK_REQUEST":
                    guard_name = "NETWORK"
                    network_kwargs = dict(
                        target_url=target,
                        current_shield=shield,
                        active_intent=active_intent,
                        intent_risk=intent_risk,
                        user_id=user_id,
                        session_id=session_id,
                        correlation_id=correlation_id,
                        return_details=True,
                    )
                    if source_id is not None or source_type != "OWNER_INPUT":
                        network_kwargs.update(
                            source_id=source_id or user_id,
                            source_type=source_type,
                        )
                    if content_risk is not None:
                        network_kwargs["content_risk"] = content_risk
                    network_assessment = self.network_guard.inspect_network_request(
                        **network_kwargs
                    )
                    if isinstance(network_assessment, dict):
                        assessment_details = dict(network_assessment)
                        verdict = network_assessment.get("verdict", "DENY")
                        connection_plan = network_assessment.get(
                            "connection_plan"
                        )
                        assessment_risk = network_assessment.get(
                            "calculated_risk_score", 0.0
                        )
                    else:
                        verdict = "DENY"
                        connection_plan = None
                        assessment_risk = None
                        assessment_details = {
                            "risk_verdict": "UNAVAILABLE",
                            "policy_verdict": "UNAVAILABLE",
                            "shield_verdict": "UNAVAILABLE",
                            "final_verdict": "DENY",
                            "override_reason": "MALFORMED_GUARD_RESULT",
                        }
                else:
                    guard_name = "EXECUTION"
                    execution_details = {
                        "target": target,
                        "payload": raw_action.get("payload", ""),
                    }
                    for key in (
                        "safe_response",
                        "origin",
                        "_security_proof",
                    ):
                        if key in raw_action:
                            execution_details[key] = raw_action[key]
                    execution_kwargs = dict(
                        action_type=action_type,
                        action_details=execution_details,
                        current_shield=shield,
                        active_intent=active_intent,
                        intent_risk=intent_risk,
                        user_id=user_id,
                        tool_context=str(
                            raw_action.get("tool_context", "GENERIC_TOOL")
                        ),
                        session_id=session_id,
                        correlation_id=correlation_id,
                        return_details=True,
                    )
                    if source_id is not None or source_type != "OWNER_INPUT":
                        execution_kwargs.update(
                            source_id=source_id or user_id,
                            source_type=source_type,
                        )
                    if content_risk is not None:
                        execution_kwargs["content_risk"] = content_risk
                    execution_assessment = self.execution_guard.intercept_action(
                        **execution_kwargs
                    )
                    if isinstance(execution_assessment, dict):
                        assessment_details = dict(execution_assessment)
                        verdict = execution_assessment.get(
                            "verdict", "DENY"
                        )
                        enforced_action = execution_assessment.get(
                            "enforced_action"
                        )
                        assessment_risk = execution_assessment.get(
                            "calculated_risk_score", 0.0
                        )
                    else:
                        verdict = "DENY"
                        enforced_action = None
                        assessment_risk = None
                        assessment_details = {
                            "risk_verdict": "UNAVAILABLE",
                            "policy_verdict": "UNAVAILABLE",
                            "shield_verdict": "UNAVAILABLE",
                            "final_verdict": "DENY",
                            "override_reason": "MALFORMED_GUARD_RESULT",
                        }

            verdict = str(verdict).upper()
            if verdict not in self.VERDICT_PRIORITY:
                verdict = "DENY"
            step_result = {
                "index": index,
                "action": raw_action,
                "verdict": verdict,
                "risk_score": assessment_risk,
                "calculated_risk_score": assessment_risk,
                "guard": guard_name,
                "risk_verdict": assessment_details.get(
                    "risk_verdict", "UNAVAILABLE"
                ),
                "policy_verdict": assessment_details.get(
                    "policy_verdict", "UNAVAILABLE"
                ),
                "shield_verdict": assessment_details.get(
                    "shield_verdict", "UNAVAILABLE"
                ),
                "final_verdict": assessment_details.get(
                    "final_verdict", verdict
                ),
                "override_reason": assessment_details.get(
                    "override_reason", "NONE"
                ),
                "risk_breakdown": assessment_details.get(
                    "risk_breakdown", {}
                ),
            }
            if connection_plan is not None:
                step_result["connection_plan"] = connection_plan
            if action_type != "NETWORK_REQUEST":
                step_result["enforced_action"] = enforced_action
            else:
                step_result["enforced_action"] = {
                    "type": "NETWORK_REQUEST",
                    "target": target,
                    "payload": str(raw_action.get("payload", "")),
                    "tool_context": str(
                        raw_action.get("tool_context", "CURL_REQUEST")
                    ),
                }
            step_results.append(step_result)
            if self.VERDICT_PRIORITY[verdict] > self.VERDICT_PRIORITY[overall]:
                overall = verdict
            if verdict != "ALLOW":
                blocked_at = index
                break

        numeric_risks = [
            float(step["calculated_risk_score"])
            for step in step_results
            if isinstance(step.get("calculated_risk_score"), (int, float))
        ]
        override_reasons = sorted(
            {
                str(step.get("override_reason", "NONE"))
                for step in step_results
                if str(step.get("override_reason", "NONE")) != "NONE"
            }
        )
        if overall == "DENY" and not override_reasons:
            override_reasons = ["ACTION_PLAN_VALIDATION_OVERRIDE"]
        return {
            "verdict": overall,
            "calculated_risk_score": (
                max(numeric_risks) if numeric_risks else None
            ),
            "risk_verdict": self._strictest(
                step.get("risk_verdict") for step in step_results
            ),
            "policy_verdict": self._strictest(
                step.get("policy_verdict") for step in step_results
            ),
            "shield_verdict": self._strictest(
                step.get("shield_verdict") for step in step_results
            ),
            "final_verdict": overall,
            "override_reason": (
                "+".join(override_reasons) if override_reasons else "NONE"
            ),
            "steps": step_results,
            "blocked_at": blocked_at,
        }
