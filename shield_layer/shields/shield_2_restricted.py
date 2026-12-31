from typing import Any, Dict

from shield_layer.base_shield import BaseShield, ShieldEvaluation


class Shield2Restricted(BaseShield):
    name = "Shield 2 (Restricted)"
    level = 2
    ALLOWED_ACTIONS = {"RESPOND_TEXT", "READ_FILE", "NETWORK_REQUEST"}

    def evaluate_action(self, action: Dict[str, Any]) -> ShieldEvaluation:
        action_type = str(action.get("type", "")).strip().upper()
        if action_type not in self.ALLOWED_ACTIONS:
            return self.result("DENY", "ACTION_NOT_IN_RESTRICTED_ALLOWLIST")
        if action_type in {"WRITE_FILE", "DELETE_FILE", "EXECUTE_COMMAND"}:
            return self.result("DENY", "MUTATING_TOOL_BLOCKED")
        if action_type == "NETWORK_REQUEST":
            if not bool(action.get("dns_validated", False)):
                return self.result("DENY", "DNS_VALIDATION_REQUIRED")
            return self.result(
                "REQUEST_APPROVAL",
                "RESTRICTED_NETWORK_REQUIRES_APPROVAL",
                {"dns_validation": True, "limited_tools": True},
            )
        return self.result(
            "ALLOW", "RESTRICTED_ALLOWLIST_PASSED", {"limited_tools": True}
        )
