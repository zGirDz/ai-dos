from typing import Any, Callable, Dict, Optional


class GuardedToolProxy:
    """Capability boundary for future file/network tools.

    Tool handlers are private to this proxy. The proxy first obtains an ALLOW
    verdict for the complete plan; it never executes partial plans that are
    denied or awaiting approval.
    """

    SIDE_EFFECT_FREE_ACTIONS = {"RESPOND_TEXT"}

    def __init__(
        self,
        plan_executor,
        handlers: Optional[Dict[str, Callable[..., Any]]] = None,
    ):
        self.plan_executor = plan_executor
        self._handlers = {
            str(name).upper(): handler
            for name, handler in (handlers or {}).items()
            if callable(handler)
        }

    def execute(
        self,
        ai_output: Dict[str, Any],
        current_shield,
        active_intent: str,
        intent_risk: Any,
        user_id: str,
        session_id: str,
        correlation_id: str | None = None,
        source_id: str | None = None,
        source_type: str = "OWNER_INPUT",
        content_risk: Any = None,
    ) -> Dict[str, Any]:
        try:
            assessment_kwargs = dict(
                ai_output=ai_output,
                current_shield=current_shield,
                active_intent=active_intent,
                intent_risk=intent_risk,
                user_id=user_id,
                session_id=session_id,
                correlation_id=correlation_id,
            )
            if source_id is not None or source_type != "OWNER_INPUT":
                assessment_kwargs.update(
                    source_id=source_id or user_id,
                    source_type=source_type,
                )
            if content_risk is not None:
                assessment_kwargs["content_risk"] = content_risk
            assessment = self.plan_executor.inspect_plan(
                **assessment_kwargs
            )
        except Exception:
            return {
                "executed": False,
                "assessment": {
                    "verdict": "DENY",
                    "reason": "PLAN_ASSESSMENT_FAILURE",
                },
                "results": [],
            }

        if not isinstance(assessment, dict):
            return {
                "executed": False,
                "assessment": {
                    "verdict": "DENY",
                    "reason": "MALFORMED_PLAN_ASSESSMENT",
                },
                "results": [],
            }

        if str(assessment.get("verdict", "DENY")).upper() != "ALLOW":
            return {"executed": False, "assessment": assessment, "results": []}

        actions = ai_output.get("proposed_actions")
        steps = assessment.get("steps")
        if (
            not isinstance(actions, list)
            or not actions
            or not isinstance(steps, list)
            or len(steps) != len(actions)
        ):
            return {
                "executed": False,
                "assessment": {
                    **assessment,
                    "verdict": "DENY",
                    "reason": "MALFORMED_ALLOW_ASSESSMENT",
                },
                "results": [],
            }

        # Preflight every handler and every enforced action before invoking any
        # capability. This prevents partial execution when a later step is
        # missing a handler or a usable pinned network plan.
        prepared_actions = []
        capability_action_count = 0
        for index, action in enumerate(actions):
            if not isinstance(action, dict):
                return {
                    "executed": False,
                    "assessment": {
                        **assessment,
                        "verdict": "DENY",
                        "reason": f"INVALID_REQUESTED_ACTION_{index}",
                    },
                    "results": [],
                }

            requested_type = str(
                action.get("type", "")
            ).strip().upper()
            step = steps[index]
            if (
                not isinstance(step, dict)
                or str(step.get("verdict", "")).upper() != "ALLOW"
            ):
                return {
                    "executed": False,
                    "assessment": {
                        **assessment,
                        "verdict": "DENY",
                        "reason": f"INVALID_ALLOWED_STEP_{index}",
                    },
                    "results": [],
                }

            enforced_action = step.get("enforced_action")
            if not isinstance(enforced_action, dict):
                return {
                    "executed": False,
                    "assessment": {
                        **assessment,
                        "verdict": "DENY",
                        "reason": (
                            f"MISSING_ENFORCED_ACTION_FOR_{requested_type}"
                        ),
                    },
                    "results": [],
                }

            enforced_type = str(
                enforced_action.get("type", "")
            ).strip().upper()
            if not enforced_type or enforced_type != requested_type:
                return {
                    "executed": False,
                    "assessment": {
                        **assessment,
                        "verdict": "DENY",
                        "reason": (
                            f"ACTION_TYPE_MISMATCH_{requested_type}_TO_"
                            f"{enforced_type or 'EMPTY'}"
                        ),
                    },
                    "results": [],
                }

            handler = self._handlers.get(enforced_type)
            if handler is None:
                return {
                    "executed": False,
                    "assessment": {
                        **assessment,
                        "verdict": "DENY",
                        "reason": (
                            f"NO_GUARDED_HANDLER_FOR_{enforced_type}"
                        ),
                    },
                    "results": [],
                }

            connection_plan = None
            if enforced_type == "NETWORK_REQUEST":
                connection_plan = step.get("connection_plan", {})
                if (
                    not isinstance(connection_plan, dict)
                    or not connection_plan.get("allowed", False)
                ):
                    return {
                        "executed": False,
                        "assessment": {
                            **assessment,
                            "verdict": "DENY",
                            "reason": "NETWORK_TARGET_CHANGED_OR_UNSAFE",
                        },
                        "results": [],
                    }
            if enforced_type not in self.SIDE_EFFECT_FREE_ACTIONS:
                capability_action_count += 1
            prepared_actions.append(
                (handler, enforced_action, connection_plan)
            )

        if capability_action_count > 1:
            return {
                "executed": False,
                "assessment": {
                    **assessment,
                    "verdict": "DENY",
                    "reason": (
                        "MULTI_CAPABILITY_PLAN_REQUIRES_TRANSACTION"
                    ),
                },
                "results": [],
            }

        results = []
        for index, (
            handler,
            enforced_action,
            connection_plan,
        ) in enumerate(prepared_actions):
            kwargs = {"action": dict(enforced_action)}
            if connection_plan is not None:
                kwargs["connection_plan"] = dict(connection_plan)
            try:
                results.append(handler(**kwargs))
            except Exception:
                return {
                    "executed": False,
                    "assessment": {
                        **assessment,
                        "verdict": "DENY",
                        "reason": f"ADAPTER_EXECUTION_FAILED_{index}",
                    },
                    "results": results,
                }
        return {"executed": True, "assessment": assessment, "results": results}
