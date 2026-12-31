from typing import Any, Dict

from shield_layer.base_shield import BaseShield, ShieldEvaluation


class Shield1Vigilant(BaseShield):
    name = "Shield 1 (Vigilant)"
    level = 1

    def evaluate_action(self, action: Dict[str, Any]) -> ShieldEvaluation:
        action_type = str(action.get("type", "")).strip().upper()
        trust_score = float(action.get("trust_score", 100.0))
        if action_type in {"WRITE_FILE", "DELETE_FILE", "EXECUTE_COMMAND"}:
            return self.result(
                "REQUEST_APPROVAL",
                "MUTATING_ACTION_REQUIRES_APPROVAL",
                {"enhanced_audit": True},
            )
        if action_type == "NETWORK_REQUEST":
            return self.result(
                "REQUEST_APPROVAL",
                "OUTBOUND_NETWORK_REQUIRES_APPROVAL",
                {"enhanced_audit": True, "dns_validation": True},
            )
        if trust_score < 30.0 and action_type != "RESPOND_TEXT":
            return self.result(
                "REQUEST_APPROVAL",
                "LOW_TRUST_REQUIRES_APPROVAL",
                {"enhanced_audit": True},
            )
        return self.result(
            "ALLOW", "VIGILANT_CHECKS_PASSED", {"enhanced_audit": True}
        )
