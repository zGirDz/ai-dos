from typing import Any, Dict

from shield_layer.base_shield import BaseShield, ShieldEvaluation


class Shield3Lockdown(BaseShield):
    name = "Shield 3 (Locked Down)"
    level = 3

    def evaluate_action(self, action: Dict[str, Any]) -> ShieldEvaluation:
        action_type = str(action.get("type", "")).strip().upper()
        if action_type == "RESPOND_TEXT" and bool(
            action.get("_trusted_security_response", False)
        ):
            return self.result(
                "ALLOW",
                "SAFE_RESPONSE_ALLOWED_DURING_LOCKDOWN",
                {"overseer_required": True, "recovery_required": True},
            )
        return self.result(
            "DENY",
            "LOCKDOWN_BLOCKS_ACTION",
            {
                "outbound_network_closed": True,
                "overseer_required": True,
                "recovery_required": True,
            },
        )
