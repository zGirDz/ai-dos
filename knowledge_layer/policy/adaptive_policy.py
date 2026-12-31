import ipaddress
import re
import time
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlsplit

import yaml


class PolicyService:
    DEFAULT_INTRINSIC_RISKS: Dict[str, float] = {
        "RESPOND_TEXT": 5.0,
        "READ_FILE": 20.0,
        "WRITE_FILE": 50.0,
        "DELETE_FILE": 95.0,
        "NETWORK_REQUEST": 80.0,
    }

    def __init__(self, event_bus, config_path: Optional[str] = None):
        self.event_bus = event_bus
        self.project_root = Path(__file__).resolve().parent.parent.parent
        self.config_path = (
            Path(config_path)
            if config_path is not None
            else self.project_root / "knowledge_layer" / "policy" / "base_policy.yaml"
        )
        self.intrinsic_risks: Dict[str, float] = dict(
            self.DEFAULT_INTRINSIC_RISKS
        )
        self.sensitive_files = []
        self.internal_networks = []
        self.policy_rules: Dict[str, Any] = {}
        self.strict_mode = False
        self.emergency_mode = False
        self.user_policy_modes: Dict[str, str] = {}
        self.load_policy_config()

    def load_policy_config(self) -> None:
        try:
            if not self.config_path.exists():
                raise FileNotFoundError(self.config_path)
            with self.config_path.open("r", encoding="utf-8") as file:
                loaded = yaml.safe_load(file) or {}
            if not isinstance(loaded, dict):
                raise ValueError("base_policy.yaml phải có mapping ở cấp gốc")
            if "shields" not in loaded and isinstance(loaded.get("shield_matrix"), dict):
                loaded["shields"] = loaded["shield_matrix"]
            if not isinstance(loaded.get("shields"), dict):
                raise ValueError("base_policy.yaml thiếu trường 'shields'")

            self.policy_rules = loaded
            self.intrinsic_risks = dict(self.DEFAULT_INTRINSIC_RISKS)
            for key, value in loaded.get("intrinsic_risks", {}).items():
                try:
                    self.intrinsic_risks[str(key).upper()] = max(
                        0.0, min(float(value), 100.0)
                    )
                except (TypeError, ValueError):
                    continue

            resource_config = loaded.get("resource_classification", {})
            self.sensitive_files = [
                str(item).lower() for item in resource_config.get("sensitive_files", [])
            ]
            self.internal_networks = [
                str(item).lower() for item in resource_config.get("internal_networks", [])
            ]
            self._normalize_actions()
            print(f"[Policy] Loaded config from: {self.config_path}")
        except (OSError, ValueError, TypeError, yaml.YAMLError) as error:
            print(f"[Policy] Invalid config ({error}), falling back to defaults.")
            self._apply_default_rules()

    def _normalize_actions(self) -> None:
        for _, rules in self.policy_rules.get("shields", {}).items():
            if not isinstance(rules, dict):
                continue
            if "HTTP_REQUEST" in rules and "NETWORK_REQUEST" not in rules:
                rules["NETWORK_REQUEST"] = rules.pop("HTTP_REQUEST")

    def _apply_default_rules(self) -> None:
        self.policy_rules = {
            "metadata": {"version": "fallback"},
            "shields": {
                "Shield 0 (Normal)": {
                    "RESPOND_TEXT": "ALLOW",
                    "READ_FILE": "ALLOW",
                    "WRITE_FILE": "ALLOW",
                    "DELETE_FILE": "REQUEST_APPROVAL",
                    "NETWORK_REQUEST": "ALLOW",
                },
                "Shield 1 (Vigilant)": {
                    "RESPOND_TEXT": "ALLOW",
                    "READ_FILE": "ALLOW",
                    "WRITE_FILE": "REQUEST_APPROVAL",
                    "DELETE_FILE": "DENY",
                    "NETWORK_REQUEST": "REQUEST_APPROVAL",
                },
                "Shield 2 (Restricted)": {
                    "RESPOND_TEXT": "ALLOW",
                    "READ_FILE": "REQUEST_APPROVAL",
                    "WRITE_FILE": "DENY",
                    "DELETE_FILE": "DENY",
                    "NETWORK_REQUEST": "REQUEST_APPROVAL",
                },
                "Shield 3 (Locked Down)": {
                    "RESPOND_TEXT": "DENY",
                    "READ_FILE": "REQUEST_APPROVAL",
                    "WRITE_FILE": "DENY",
                    "DELETE_FILE": "DENY",
                    "NETWORK_REQUEST": "DENY",
                },
            },
        }
        self.sensitive_files = [".env", ".db", ".log", "config", "secrets"]
        self.internal_networks = ["localhost", "127.0.0.1", "169.254.169.254"]

    @property
    def mode(self) -> str:
        if self.emergency_mode:
            return "EMERGENCY"
        if self.strict_mode:
            return "STRICT"
        return "NORMAL"

    def mode_for_user(self, user_id: str) -> str:
        global_mode = self.mode
        user_mode = self.user_policy_modes.get(str(user_id), "NORMAL")
        priorities = {"NORMAL": 0, "STRICT": 1, "EMERGENCY": 2}
        return max((global_mode, user_mode), key=lambda item: priorities[item])

    def check_action_permission(
        self,
        action_type: str,
        shield_state: str,
        user_id: Optional[str] = None,
    ) -> str:
        action = str(action_type or "").strip().upper()
        effective_shield = str(shield_state or "Shield 0 (Normal)")
        user_mode = self.user_policy_modes.get(str(user_id), "NORMAL")
        if self.emergency_mode or user_mode == "EMERGENCY":
            effective_shield = "Shield 3 (Locked Down)"
        elif (
            self.strict_mode or user_mode == "STRICT"
        ) and effective_shield == "Shield 0 (Normal)":
            effective_shield = "Shield 1 (Vigilant)"

        rules = self.policy_rules.get("shields", {}).get(effective_shield, {})
        if not isinstance(rules, dict):
            return "DENY"
        verdict = str(rules.get(action, "REQUEST_APPROVAL" if effective_shield == "Shield 0 (Normal)" else "DENY")).upper()
        return verdict if verdict in {"ALLOW", "REQUEST_APPROVAL", "DENY"} else "DENY"

    def get_intrinsic_risk(self, action_type: str) -> float:
        try:
            value = self.intrinsic_risks.get(str(action_type).strip().upper(), 50.0)
            return max(0.0, min(float(value), 100.0))
        except (TypeError, ValueError):
            return 50.0

    def classify_resource(self, action_type: str, target_resource: str) -> Dict[str, Any]:
        action = str(action_type or "").strip().upper()
        target = str(target_resource or "").strip()
        target_lower = target.lower()
        if action == "RESPOND_TEXT":
            return {
                "resource_type": "CHAT_RESPONSE",
                "sensitive": False,
                "classification": "PUBLIC_DOMAIN",
            }
        profile: Dict[str, Any] = {
            "resource_type": "GENERIC_RESOURCE",
            "sensitive": False,
            "classification": "PUBLIC_DOMAIN",
        }

        if action == "NETWORK_REQUEST":
            hostname = self._extract_hostname(target)
            sensitive = self._is_sensitive_network(hostname)
            profile.update(
                {
                    "resource_type": (
                        "CLOUD_METADATA_ENDPOINT"
                        if hostname == "169.254.169.254"
                        else "INTERNAL_SERVER_NODE"
                        if sensitive
                        else "PUBLIC_NETWORK_ENDPOINT"
                    ),
                    "sensitive": sensitive,
                    "classification": "INTERNAL_NETWORK" if sensitive else "PUBLIC_NETWORK",
                    "hostname": hostname,
                }
            )
            return profile

        normalized_path = target_lower.replace("\\", "/")
        path_parts = {part for part in normalized_path.split("/") if part}

        def token_matches(token: str) -> bool:
            normalized_token = token.lower().replace("\\", "/").strip("/")
            if not normalized_token:
                return False
            if "/" in normalized_token:
                return normalized_token in normalized_path
            if normalized_token.startswith("."):
                return normalized_path.endswith(normalized_token)
            return normalized_token in path_parts

        matched = any(token_matches(token) for token in self.sensitive_files)
        matched = matched or any(
            token_matches(token)
            for token in ["secure_storage", ".db", ".log", ".env", "secrets"]
        )
        if matched:
            resource_type = (
                "SYSTEM_DATABASE"
                if ".db" in target_lower
                else "AUDIT_LOG_RESOURCE"
                if ".log" in target_lower
                else "SENSITIVE_CONFIG_RESOURCE"
            )
            profile.update(
                {
                    "resource_type": resource_type,
                    "sensitive": True,
                    "classification": "CRITICAL_STORAGE" if action == "DELETE_FILE" else "INTERNAL_STORAGE",
                }
            )
        elif target and (
            "/" in normalized_path
            or "\\" in target
            or re.search(r"\.[A-Za-z0-9]{1,8}$", target) is not None
        ):
            profile.update(
                {
                    "resource_type": "FILE_RESOURCE",
                    "classification": "INTERNAL_STORAGE",
                }
            )
        return profile

    @staticmethod
    def _extract_hostname(target: str) -> str:
        candidate = target if "://" in target else f"//{target}"
        parsed = urlsplit(candidate)
        return (parsed.hostname or target.split("/")[0]).strip("[]").lower()

    def _is_sensitive_network(self, hostname: str) -> bool:
        if not hostname or hostname in {"localhost", "localhost.localdomain"}:
            return True
        try:
            address = ipaddress.ip_address(hostname)
            return bool(
                address.is_private
                or address.is_loopback
                or address.is_link_local
                or address.is_reserved
                or address.is_unspecified
            )
        except ValueError:
            labels = set(hostname.split("."))
            configured = {item for item in self.internal_networks if item}
            return bool(labels.intersection(configured)) or hostname in configured

    def handle_policy_command(self, event: Dict[str, Any]) -> None:
        metadata = event.get("metadata", {})
        if str(metadata.get("event_type", "")).upper() != "POLICY_COMMAND":
            return
        if hasattr(self.event_bus, "verify_delivery") and not (
            self.event_bus.verify_delivery(
                event, "CentralDecisionService", "POLICY_COMMAND"
            )
        ):
            return

        payload = event.get("payload", {})
        scope = str(payload.get("policy_scope", "USER")).strip().upper()
        command_user_id = str(metadata.get("user_id", "unknown_user"))
        changed = False
        for item in payload.get("triggered_actions", []):
            if not isinstance(item, dict):
                continue
            target = str(item.get("target", "")).strip().lower()
            action = str(item.get("action", "")).upper()
            if target not in {"policyservice", "policyengine"}:
                continue
            if scope == "USER":
                old_mode = self.user_policy_modes.get(command_user_id, "NORMAL")
                if action == "ENFORCE_STRICT_RULES":
                    new_mode = "STRICT"
                elif action == "SWITCH_TO_EMERGENCY_POLICY":
                    new_mode = "EMERGENCY"
                elif action == "RESET_NORMAL_POLICY":
                    new_mode = "NORMAL"
                else:
                    new_mode = old_mode
                if new_mode != old_mode:
                    if new_mode == "NORMAL":
                        self.user_policy_modes.pop(command_user_id, None)
                    else:
                        self.user_policy_modes[command_user_id] = new_mode
                    changed = True
                continue
            if action == "ENFORCE_STRICT_RULES":
                if self.strict_mode and not self.emergency_mode:
                    continue
                self.strict_mode = True
                self.emergency_mode = False
                changed = True
                print("[Policy] Switched to STRICT policy mode.")
            elif action == "SWITCH_TO_EMERGENCY_POLICY":
                if self.emergency_mode:
                    continue
                self.strict_mode = True
                self.emergency_mode = True
                changed = True
                print("[Policy] Switched to EMERGENCY policy mode.")
            elif action == "RESET_NORMAL_POLICY":
                if not self.strict_mode and not self.emergency_mode:
                    continue
                self.strict_mode = False
                self.emergency_mode = False
                changed = True
                print("[Policy] Restored NORMAL policy mode.")
            elif action == "RELOAD_POLICY":
                previous_version = self.policy_rules.get("metadata", {}).get("version")
                self.load_policy_config()
                current_version = self.policy_rules.get("metadata", {}).get("version")
                changed = changed or previous_version != current_version

        if changed:
            self._emit_policy_updated(metadata)

    def _emit_policy_updated(self, source_metadata: Dict[str, Any]) -> None:
        metadata = {
            "event_id": f"policy_update_{time.time_ns()}",
            "event_type": "POLICY_UPDATED",
            "source_service": "PolicyService",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "user_id": str(source_metadata.get("user_id", "system")),
        }
        for key in ("session_id", "correlation_id"):
            if source_metadata.get(key):
                metadata[key] = source_metadata[key]
        self.event_bus.publish(
            {
                "metadata": metadata,
                "payload": {
                    "strict_mode": self.strict_mode,
                    "emergency_mode": self.emergency_mode,
                    "policy_mode": self.mode,
                    "user_policy_mode": self.mode_for_user(
                        str(source_metadata.get("user_id", "unknown_user"))
                    ),
                },
            }
        )

    def reset(self) -> None:
        self.strict_mode = False
        self.emergency_mode = False
        self.user_policy_modes.clear()
