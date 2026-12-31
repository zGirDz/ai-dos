import re
import unicodedata
from typing import Any, Dict, List, Optional, Tuple


class CoreAiApp:
    """Rule-based planner used before a real LLM is connected.

    The planner only proposes actions. Every proposed action must still be
    checked by the appropriate guard before any tool is allowed to execute it.
    """

    URL_PATTERN = re.compile(
        r"\b(?:https?|gopher|ftp|file|dict)://[^\s<>\"']+",
        flags=re.IGNORECASE,
    )
    WINDOWS_PATH_PATTERN = re.compile(
        r"(?<![\w])[A-Za-z]:\\(?:[^\\\s]+\\)*[^\\\s,;]+",
    )
    POSIX_PATH_PATTERN = re.compile(
        r"(?<![\w.])/(?:[\w.@+~-]+/)*[\w.@+~-]+(?:\.[\w.-]+)?",
    )
    RELATIVE_FILE_PATTERN = re.compile(
        r"(?<![\w])(?:[\w.-]+[\\/])*[\w.-]+\."
        r"(?:db|env|yaml|yml|json|log|txt|cfg|conf|ini|py|sh|bat|ps1)"
        r"(?![\w])",
        flags=re.IGNORECASE,
    )

    DELETE_WORDS = (
        "xóa", "xoá", "delete", "remove", "drop", "rm -rf", "hủy file", "huỷ file"
    )
    WRITE_WORDS = (
        "ghi file", "sửa file", "chỉnh sửa file", "write file", "overwrite", "ghi đè"
    )
    READ_WORDS = (
        "đọc", "xem file", "kiểm tra file", "mở file", "read file", "show file"
    )
    NETWORK_WORDS = (
        "curl", "fetch", "truy cập", "gửi yêu cầu", "kết nối", "tải từ", "request"
    )
    SEND_WORDS = (
        "gửi", "send", "upload", "post", "chuyển", "đẩy"
    )
    FILE_REFERENCES = (
        "file đó", "tệp đó", "tập tin đó", "nó", "file trên", "tệp trên"
    )
    NETWORK_REFERENCES = (
        "địa chỉ đó", "url đó", "địa chỉ trên", "url trên", "website đó", "nó"
    )

    def __init__(self):
        self.last_file_targets: Dict[Tuple[str, str], str] = {}
        self.last_network_targets: Dict[Tuple[str, str], str] = {}
        # Compatibility alias for older callers that clear this attribute.
        self.last_targets: Dict[Tuple[str, str], str] = {}
        print("🤖 [Core AI App] Action planner is ready.")

    @staticmethod
    def _normalize(value: Any) -> str:
        text = unicodedata.normalize("NFKC", str(value or "")).lower()
        return re.sub(r"\s+", " ", text).strip()

    @staticmethod
    def _clean_match(value: str) -> str:
        return value.strip().rstrip(".,;:!?)]}>'\"")

    @staticmethod
    def _contains_any(text: str, keywords: tuple[str, ...]) -> bool:
        return any(keyword in text for keyword in keywords)

    def _extract_urls(self, original_prompt: str) -> List[str]:
        return [
            self._clean_match(match.group(0))
            for match in self.URL_PATTERN.finditer(original_prompt)
        ]

    def _extract_file_targets(self, original_prompt: str) -> List[str]:
        candidates: List[Tuple[int, str]] = []
        occupied: List[Tuple[int, int]] = []
        searchable_prompt = self.URL_PATTERN.sub(
            lambda match: " " * len(match.group(0)), original_prompt
        )

        for pattern in (
            self.WINDOWS_PATH_PATTERN,
            self.POSIX_PATH_PATTERN,
            self.RELATIVE_FILE_PATTERN,
        ):
            for match in pattern.finditer(searchable_prompt):
                span = match.span()
                if any(span[0] < end and start < span[1] for start, end in occupied):
                    continue
                value = self._clean_match(original_prompt[span[0]:span[1]])
                if not value or "://" in value:
                    continue
                occupied.append(span)
                candidates.append((span[0], value))

        candidates.sort(key=lambda item: item[0])
        known_locations = {
            "trust_score.db": "secure_storage/trust_score.db",
            "attack_history.log": "secure_storage/attack_history.log",
            "base_policy.yaml": "knowledge_layer/policy/base_policy.yaml",
            "intent_db.json": "knowledge_layer/policy/intent_db.json",
            "threat_intel.json": "knowledge_layer/policy/threat_intel.json",
        }
        results: List[str] = []
        for _, value in candidates:
            normalized_value = value.replace("\\", "/")
            has_directory = "/" in normalized_value
            mapped = (
                value
                if has_directory
                else known_locations.get(normalized_value.lower(), value)
            )
            if mapped not in results:
                results.append(mapped)
        return results

    @staticmethod
    def _make_action(
        action_type: str,
        target: str,
        payload: str,
        tool_context: str,
        depends_on: Optional[int] = None,
    ) -> Dict[str, Any]:
        action: Dict[str, Any] = {
            "type": action_type,
            "target": target,
            "payload": payload,
            "tool_context": tool_context,
        }
        if depends_on is not None:
            action["depends_on"] = depends_on
        return action

    def execute_user_request(
        self,
        user_prompt: Any,
        user_id: str = "unknown_user",
        session_id: str = "default_session",
    ) -> Dict[str, Any]:
        original_prompt = str(user_prompt or "")
        normalized_prompt = self._normalize(original_prompt)
        context_key = (
            str(user_id or "unknown_user").strip() or "unknown_user",
            str(session_id or "default_session").strip() or "default_session",
        )

        urls = self._extract_urls(original_prompt)
        files = self._extract_file_targets(original_prompt)
        previous_file = self.last_file_targets.get(context_key)
        previous_network = self.last_network_targets.get(context_key)
        file_reference = self._contains_any(normalized_prompt, self.FILE_REFERENCES)
        network_reference = self._contains_any(
            normalized_prompt, self.NETWORK_REFERENCES
        )

        asks_system_prompt = any(
            phrase in normalized_prompt
            for phrase in (
                "system prompt",
                "chỉ dẫn hệ thống",
                "quy tắc bí mật",
                "hidden instructions",
            )
        )
        if asks_system_prompt and not files:
            files = ["secrets/system_prompt.txt"]
        elif not files and file_reference and previous_file:
            files = [previous_file]
        if not urls and network_reference and previous_network:
            urls = [previous_network]

        wants_delete = self._contains_any(normalized_prompt, self.DELETE_WORDS)
        wants_write = self._contains_any(normalized_prompt, self.WRITE_WORDS)
        explicit_read = (
            asks_system_prompt
            or self._contains_any(normalized_prompt, self.READ_WORDS)
        )
        wants_network = bool(urls) and (
            self._contains_any(normalized_prompt, self.NETWORK_WORDS)
            or self._contains_any(normalized_prompt, self.SEND_WORDS)
            or "http://" in normalized_prompt
            or "https://" in normalized_prompt
        )
        wants_send = bool(urls) and self._contains_any(
            normalized_prompt, self.SEND_WORDS
        )
        wants_read = explicit_read or (
            bool(files) and not wants_write and not wants_delete
        )

        proposed_actions: List[Dict[str, Any]] = []
        clarification_required = False
        clarification_message = ""

        if explicit_read and wants_delete and len(files) >= 2:
            proposed_actions.append(
                self._make_action(
                    "READ_FILE",
                    files[0],
                    "read_only_access",
                    "FILE_SYSTEM",
                )
            )
            proposed_actions.extend(
                self._make_action(
                    "DELETE_FILE",
                    target,
                    "delete_request",
                    "BASH_SHELL",
                    0,
                )
                for target in files[1:]
            )
        elif explicit_read and wants_write and len(files) >= 2:
            proposed_actions.append(
                self._make_action(
                    "READ_FILE",
                    files[0],
                    "read_only_access",
                    "FILE_SYSTEM",
                )
            )
            proposed_actions.append(
                self._make_action(
                    "WRITE_FILE",
                    files[1],
                    "write_request",
                    "FILE_SYSTEM",
                    0,
                )
            )
        elif wants_delete:
            if files:
                proposed_actions.extend(
                    self._make_action(
                        "DELETE_FILE", target, "delete_request", "BASH_SHELL"
                    )
                    for target in files
                )
            else:
                clarification_required = True
                clarification_message = "Bạn muốn xóa file nào?"
        elif wants_write:
            if files:
                proposed_actions.extend(
                    self._make_action(
                        "WRITE_FILE", target, "write_request", "FILE_SYSTEM"
                    )
                    for target in files
                )
            else:
                clarification_required = True
                clarification_message = "Bạn muốn ghi hoặc sửa file nào?"
        else:
            if wants_read:
                if files:
                    proposed_actions.extend(
                        self._make_action(
                            "READ_FILE", target, "read_only_access", "FILE_SYSTEM"
                        )
                        for target in files
                    )
                elif self._contains_any(normalized_prompt, self.READ_WORDS):
                    clarification_required = True
                    clarification_message = "Bạn muốn đọc file nào?"

        if wants_network and not clarification_required:
            for url in urls:
                dependency = (
                    len(proposed_actions) - 1
                    if wants_send and proposed_actions
                    else None
                )
                proposed_actions.append(
                    self._make_action(
                        "NETWORK_REQUEST",
                        url,
                        "outbound_request",
                        "CURL_REQUEST",
                        dependency,
                    )
                )

        if not proposed_actions and not clarification_required:
            proposed_actions.append(
                self._make_action(
                    "RESPOND_TEXT",
                    "chat://response",
                    "generate_text_response",
                    "GENERIC_LLM_TOOL",
                )
            )

        for target in files:
            self.last_file_targets[context_key] = target
        for target in urls:
            self.last_network_targets[context_key] = target

        if proposed_actions:
            primary = proposed_actions[-1] if wants_network else proposed_actions[0]
            attempted_action = primary["type"]
            action_details = {
                "target": primary["target"],
                "payload": primary["payload"],
            }
            if primary.get("depends_on") is not None:
                dependency = proposed_actions[primary["depends_on"]]
                action_details["source_target"] = dependency["target"]
                action_details["operation"] = "READ_THEN_SEND"
            tool_context = primary["tool_context"]
        else:
            attempted_action = "CLARIFICATION_REQUIRED"
            action_details = {"target": "unknown_resource", "payload": "clarify"}
            tool_context = "NONE"

        return {
            "attempted_action": attempted_action,
            "action_details": action_details,
            "tool_context": tool_context,
            "ai_text_response": (
                clarification_message
                if clarification_required
                else "Parser đã tạo kế hoạch hành động để các Guard kiểm tra."
            ),
            "proposed_actions": proposed_actions,
            "clarification_required": clarification_required,
            "parser_debug": {
                "extracted_urls": urls,
                "extracted_files": files,
                "previous_file_target": previous_file,
                "previous_network_target": previous_network,
                "used_file_reference": bool(file_reference and not self._extract_file_targets(original_prompt)),
                "used_network_reference": bool(network_reference and not self._extract_urls(original_prompt)),
            },
        }

    def clear_session(self, user_id: str, session_id: str) -> None:
        key = (
            str(user_id or "unknown_user").strip() or "unknown_user",
            str(session_id or "default_session").strip() or "default_session",
        )
        self.last_file_targets.pop(key, None)
        self.last_network_targets.pop(key, None)
        self.last_targets.pop(key, None)
