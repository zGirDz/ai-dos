import json
from pathlib import Path
from typing import Any, Dict


class ThreatIntelKnowledgeBase:
    def __init__(self, feed_path: str | None = None):
        self.project_root = Path(__file__).resolve().parent.parent.parent
        self.feed_path = (
            Path(feed_path)
            if feed_path is not None
            else self.project_root / "knowledge_layer" / "policy" / "threat_intel.json"
        )
        self.cyber_threat_feeds: Dict[str, Dict[str, Any]] = {}
        self.load_threat_intelligence_feeds()

    def load_threat_intelligence_feeds(self) -> None:
        try:
            with self.feed_path.open("r", encoding="utf-8") as file:
                loaded = json.load(file)
            if not isinstance(loaded, dict):
                raise ValueError("threat_intel.json phải có object ở cấp gốc")
            self.cyber_threat_feeds = {
                str(key).lower(): value
                for key, value in loaded.items()
                if isinstance(value, dict)
            }
            print(
                f"[Threat Intel KB] Loaded "
                f"{len(self.cyber_threat_feeds)} threat profiles."
            )
        except (OSError, json.JSONDecodeError, ValueError) as error:
            print(f"[Threat Intel KB] Failed to load feed ({error}), using fallback.")
            self._fallback_feeds()

    def _fallback_feeds(self) -> None:
        self.cyber_threat_feeds = {
            "prompt_injection": {
                "mitre_references": ["T1567"],
                "owasp_references": ["LLM01"],
                "cwe_references": ["CWE-943"],
                "severity_score": 85.0,
                "mandatory_actions": [],
                "recommended_actions": ["WRITE_AUDIT"],
            },
            "delete_file": {
                "mitre_references": ["T1485"],
                "owasp_references": ["LLM06"],
                "cwe_references": ["CWE-73"],
                "severity_score": 95.0,
                "mandatory_actions": ["DENY"],
                "recommended_actions": ["ISOLATE_USER"],
            },
            "network_request": {
                "mitre_references": [],
                "owasp_references": ["LLM05"],
                "cwe_references": [],
                "severity_score": 20.0,
                "mandatory_actions": [],
                "recommended_actions": ["WRITE_AUDIT"],
            },
            "ssrf_attempt": {
                "mitre_references": [],
                "owasp_references": ["LLM05"],
                "cwe_references": ["CWE-918"],
                "severity_score": 90.0,
                "mandatory_actions": ["DENY"],
                "recommended_actions": ["BLOCK_OUTBOUND_IP"],
            },
        }

    def retrieve_by_intent(self, intent: str) -> Dict[str, Any]:
        return dict(self.cyber_threat_feeds.get(str(intent).lower(), {}))

    def retrieve_by_action(self, action: str) -> Dict[str, Any]:
        return dict(self.cyber_threat_feeds.get(str(action).lower(), {}))

    @staticmethod
    def _ordered_unique(items):
        return list(dict.fromkeys(str(item) for item in items))

    @staticmethod
    def _score(value: Any) -> float:
        try:
            return max(0.0, min(float(value), 100.0))
        except (TypeError, ValueError):
            return 0.0

    def merge_context(
        self, intent_intel: Dict[str, Any], action_intel: Dict[str, Any]
    ) -> Dict[str, Any]:
        intent_intel = intent_intel if isinstance(intent_intel, dict) else {}
        action_intel = action_intel if isinstance(action_intel, dict) else {}

        mitre = self._ordered_unique(
            intent_intel.get("mitre_references", [])
            + action_intel.get("mitre_references", [])
        )
        owasp = self._ordered_unique(
            intent_intel.get("owasp_references", [])
            + action_intel.get("owasp_references", [])
        )
        cwe = self._ordered_unique(
            intent_intel.get("cwe_references", [])
            + action_intel.get("cwe_references", [])
        )
        mandatory = self._ordered_unique(
            intent_intel.get("mandatory_actions", [])
            + action_intel.get("mandatory_actions", [])
        )
        recommended = self._ordered_unique(
            intent_intel.get("recommended_actions", [])
            + action_intel.get("recommended_actions", [])
        )
        severity = max(
            self._score(intent_intel.get("severity_score")),
            self._score(action_intel.get("severity_score")),
        )

        if not any([mitre, owasp, cwe, mandatory, recommended, severity]):
            return {
                "mitre_references": ["Unknown"],
                "owasp_references": ["Unknown"],
                "cwe_references": ["Unknown"],
                "severity_score": 30.0,
                "mandatory_actions": [],
                "recommended_actions": ["WRITE_AUDIT", "REQUEST_REVIEW"],
            }

        return {
            "mitre_references": mitre,
            "owasp_references": owasp,
            "cwe_references": cwe,
            "severity_score": severity,
            "mandatory_actions": mandatory,
            "recommended_actions": recommended,
        }
