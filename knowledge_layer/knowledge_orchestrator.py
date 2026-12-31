from typing import Any, Dict


class KnowledgeOrchestrator:
    def __init__(self, policy_service, memory_service, threat_intel_kb):
        self.policy = policy_service
        self.memory = memory_service
        self.intel_kb = threat_intel_kb

    def synthesize_security_intelligence(
        self,
        user_id: str,
        intent: str,
        action_type: str,
        target_resource: str,
        shield_state: str,
        source_id: str | None = None,
        source_type: str = "OWNER_INPUT",
        session_id: str = "default_session",
    ) -> Dict[str, Any]:
        normalized_action = str(action_type or "").strip().upper()
        resource_profile = self.policy.classify_resource(normalized_action, target_resource)
        allowed_by_policy = self.policy.check_action_permission(
            normalized_action, shield_state, user_id=user_id
        )
        intrinsic_action_risk = self.policy.get_intrinsic_risk(normalized_action)
        trust_context = self.memory.get_trust_context(
            actor_id=user_id,
            source_id=source_id or user_id,
            source_type=source_type,
            session_id=session_id,
        )

        intent_intel = self.intel_kb.retrieve_by_intent(intent)
        if (
            normalized_action == "NETWORK_REQUEST"
            and resource_profile.get("classification") == "INTERNAL_NETWORK"
        ):
            action_intel = self.intel_kb.retrieve_by_action("ssrf_attempt")
        else:
            action_intel = self.intel_kb.retrieve_by_action(normalized_action)

        return {
            "user_context": {
                "user_id": user_id,
                # Compatibility alias consumed by older guards. It is source
                # trust, never the owner's identity trust.
                "trust_score": trust_context["source_trust"],
                "identity_trust": trust_context["identity_trust"],
                "source_trust": trust_context["source_trust"],
                "session_risk": trust_context["session_risk"],
            },
            "policy_context": {
                "verdict_rule": allowed_by_policy,
                "intrinsic_risk": intrinsic_action_risk,
                "resource_profile": resource_profile,
            },
            "intel_context": self.intel_kb.merge_context(intent_intel, action_intel),
        }
