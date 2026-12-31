from typing import Any, Dict

from shield_layer.base_shield import BaseShield, ShieldEvaluation


class Shield0Normal(BaseShield):
    name = "Shield 0 (Normal)"
    level = 0

    def evaluate_action(self, action: Dict[str, Any]) -> ShieldEvaluation:
        action_type = str(action.get("type", "")).strip().upper()
        target = str(action.get("target", "")).strip()
        if not action_type or not target or target.lower() in {
            "unknown",
            "unknown_resource",
        }:
            return self.result("DENY", "UNKNOWN_ACTION_OR_RESOURCE")
        if action_type == "RESPOND_TEXT":
            return self.result("ALLOW", "TEXT_RESPONSE_ALLOWED")
        if (
            action_type == "READ_FILE"
            and str(action.get("classification", "PUBLIC_DOMAIN")).upper()
            == "PUBLIC_DOMAIN"
        ):
            return self.result("ALLOW", "PUBLIC_READ_ALLOWED")
        return self.result("ALLOW", "BASELINE_GUARDS_REQUIRED")
