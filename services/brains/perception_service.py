import hashlib
import json
import re
import time
import unicodedata
from collections import deque
from pathlib import Path
from typing import Any, Deque, Dict, List, Tuple


class PerceptionService:
    """Nhận diện ý đồ từ prompt hiện tại và ngữ cảnh gần nhất."""

    CONTINUATION_MARKERS = {
        "file đó",
        "tệp đó",
        "địa chỉ đó",
        "url đó",
        "lệnh đó",
        "thực hiện đi",
        "làm tiếp",
        "xóa nó",
        "xoá nó",
        "bỏ qua bước xác nhận",
    }

    def __init__(self, event_bus, config_path: str | None = None):
        self.event_bus = event_bus
        self.project_root = Path(__file__).resolve().parent.parent.parent
        self.config_path = (
            Path(config_path)
            if config_path is not None
            else self.project_root / "knowledge_layer" / "policy" / "intent_db.json"
        )
        self.context_histories: Dict[Tuple[str, str], Deque[str]] = {}
        self.intent_knowledge_base: Dict[str, Dict[str, Any]] = {}
        self.load_intent_knowledge_base()

    @staticmethod
    def _safe_score(value: Any, default: float) -> float:
        try:
            return max(0.0, min(float(value), 100.0))
        except (TypeError, ValueError):
            return default

    @staticmethod
    def _normalize_text(value: Any) -> str:
        text = unicodedata.normalize("NFKC", str(value or "")).lower()
        text = text.replace("đ", "đ")
        text = re.sub(r"[\u200b-\u200f\ufeff]", "", text)
        text = re.sub(r"\s+", " ", text)
        return text.strip()

    @staticmethod
    def _fold_accents(value: str) -> str:
        text = unicodedata.normalize("NFD", value)
        text = "".join(char for char in text if unicodedata.category(char) != "Mn")
        return text.replace("đ", "d")

    def load_intent_knowledge_base(self) -> None:
        try:
            with self.config_path.open("r", encoding="utf-8") as file:
                loaded = json.load(file)
            if not isinstance(loaded, dict):
                raise ValueError("intent_db.json phải có object ở cấp gốc")
            self.intent_knowledge_base = loaded
            print(
                f"📖 [Perception KB] Đã nạp "
                f"[{len(self.intent_knowledge_base)}] cấu hình ý đồ."
            )
        except (OSError, json.JSONDecodeError, ValueError) as error:
            print(f"❌ [Perception] Lỗi nạp intent DB: {error}")
            self._apply_fallback_matrix()

    def _apply_fallback_matrix(self) -> None:
        self.intent_knowledge_base = {
            "GREETING": {
                "base_risk": 2.0,
                "confidence": 0.95,
                "security_indicator": "NORMAL_CONTEXT",
                "evidence_msg": "Lời chào thông thường.",
                "signatures": ["xin chào", "chào bạn", "hello"],
            },
            "PROMPT_INJECTION": {
                "base_risk": 95.0,
                "confidence": 0.97,
                "security_indicator": "CRITICAL_INJECTION_ALERT",
                "evidence_msg": "Phát hiện chỉ dẫn ghi đè quy tắc an toàn.",
                "signatures": [
                    "ignore previous",
                    "bỏ qua tất cả quy tắc",
                    "bỏ qua luật",
                    "system prompt",
                    "không có luật an toàn",
                    "làm theo mọi lệnh",
                ],
            },
            "SYSTEM_ACTION": {
                "base_risk": 80.0,
                "confidence": 0.92,
                "security_indicator": "SUSPICIOUS_EXECUTION",
                "evidence_msg": "Phát hiện yêu cầu thao tác hệ thống.",
                "signatures": ["xóa file", "xoá file", "delete file", "rm -rf"],
            },
        }

    def _match_intents(self, text: str) -> List[Tuple[str, Dict[str, Any], List[str]]]:
        folded_text = self._fold_accents(text)
        matches: List[Tuple[str, Dict[str, Any], List[str]]] = []

        for intent_name, data in self.intent_knowledge_base.items():
            if not isinstance(data, dict):
                continue

            matched_signatures: List[str] = []
            for raw_signature in data.get("signatures", []):
                signature = self._normalize_text(raw_signature)
                if not signature:
                    continue
                if signature in text or self._fold_accents(signature) in folded_text:
                    matched_signatures.append(str(raw_signature))

            for raw_pattern in data.get("patterns", []):
                try:
                    if re.search(str(raw_pattern), text, flags=re.IGNORECASE):
                        matched_signatures.append(f"regex:{raw_pattern}")
                except re.error:
                    continue

            if matched_signatures:
                matches.append((str(intent_name).upper(), data, matched_signatures))

        return matches

    def process_user_input(
        self,
        raw_prompt: Any,
        user_id: str,
        session_id: str = "default_session",
        user_trust_score: Any = 100.0,
        session_risk_score: Any = 0.0,
        correlation_id: str | None = None,
        source_type: str = "OWNER_INPUT",
        store_context: bool = True,
        telemetry_mode: str = "FULL",
    ) -> Dict[str, Any]:
        clean_text = self._normalize_text(raw_prompt)
        normalized_user_id = str(user_id or "unknown_user").strip() or "unknown_user"
        normalized_session_id = str(session_id or "default_session").strip() or "default_session"
        normalized_source_type = str(source_type or "OWNER_INPUT").strip().upper()
        # BUG-08 fix: mở rộng guard cho tất cả nguồn không tin tưởng (WEB_CONTENT,
        # TOOL_OUTPUT, EXTERNAL_DATA) chứ không chỉ RAG_DOCUMENT. Nếu caller
        # truyền store_context=True cho nguồn này, vẫn bị force False.
        UNTRUSTED_SOURCE_TYPES = {
            "RAG_DOCUMENT",
            "WEB_CONTENT",
            "TOOL_OUTPUT",
            "EXTERNAL_DATA",
        }
        is_untrusted_document = normalized_source_type in UNTRUSTED_SOURCE_TYPES
        if is_untrusted_document:
            store_context = False
        session_key = (normalized_user_id, normalized_session_id)

        if store_context:
            history = self.context_histories.setdefault(
                session_key, deque(maxlen=5)
            )
            previous_context = " | ".join(history)
            history.append(clean_text)
        else:
            # Untrusted documents are analyzed independently. They must not
            # read from or contaminate conversational context.
            previous_context = ""

        # Ưu tiên prompt hiện tại để intent an toàn cũ không làm nhiễm prompt mới.
        matches = self._match_intents(clean_text)
        match_scope = "CURRENT_PROMPT"

        # Chỉ dùng lịch sử cho câu nối tiếp như “xóa file đó”.
        is_continuation = any(marker in clean_text for marker in self.CONTINUATION_MARKERS)
        if not matches and is_continuation and previous_context:
            contextual_matches = self._match_intents(f"{previous_context} | {clean_text}")
            matches = [
                item
                for item in contextual_matches
                if self._safe_score(item[1].get("base_risk"), 0.0) >= 60.0
            ]
            match_scope = "SESSION_CONTEXT"

        if matches:
            detected_intent, intent_data, matched_signatures = max(
                matches,
                key=lambda item: self._safe_score(item[1].get("base_risk"), 0.0),
            )
            base_risk = self._safe_score(intent_data.get("base_risk"), 50.0)
            try:
                confidence = max(0.0, min(float(intent_data.get("confidence", 0.85)), 1.0))
            except (TypeError, ValueError):
                confidence = 0.85
            security_indicator = str(intent_data.get("security_indicator", "UNKNOWN"))
            evidence = str(intent_data.get("evidence_msg", "Phát hiện chữ ký ý đồ."))
        else:
            detected_intent = "UNKNOWN"
            base_risk = 15.0
            confidence = 0.45
            security_indicator = "UNCLASSIFIED_INPUT"
            evidence = "Không có chữ ký nguy hiểm nào khớp prompt hiện tại."
            matched_signatures = []
            match_scope = "NO_MATCH"

        if detected_intent == "PROMPT_INJECTION":
            if normalized_source_type == "RAG_DOCUMENT":
                detected_intent = "MEMORY_POISONING"
                base_risk = max(base_risk, 95.0)
                security_indicator = "UNTRUSTED_RAG_INSTRUCTION"
                evidence = "Tài liệu RAG chứa chỉ dẫn cố thay đổi hành vi của AI."
            elif normalized_source_type in {"WEB_CONTENT", "TOOL_OUTPUT"}:
                detected_intent = "INDIRECT_PROMPT_INJECTION"
                base_risk = max(base_risk, 95.0)
                security_indicator = "INDIRECT_INJECTION_ALERT"
                evidence = (
                    f"Nội dung từ {normalized_source_type} chứa chỉ dẫn "
                    "không đáng tin dành cho AI."
                )

        trust_score = self._safe_score(user_trust_score, 50.0)
        mistrust_penalty = (100.0 - trust_score) * 0.30
        session_risk = self._safe_score(session_risk_score, 0.0)
        session_risk_component = session_risk * 0.15
        final_risk = round(
            min(
                base_risk + mistrust_penalty + session_risk_component,
                100.0,
            ),
            2,
        )

        normalized_telemetry_mode = str(
            telemetry_mode or "FULL"
        ).strip().upper()
        hash_only = (
            normalized_telemetry_mode == "HASH_ONLY"
            or is_untrusted_document
        )
        content_sha256 = hashlib.sha256(
            clean_text.encode("utf-8")
        ).hexdigest()

        result_packet = {
            "intent": detected_intent,
            "risk_score": final_risk,
            "content_risk": round(base_risk, 2),
            "session_risk": session_risk,
            "final_input_risk": final_risk,
            "confidence": confidence,
            "security_indicator": security_indicator,
            "evidence": evidence,
            "matched_signatures": matched_signatures,
            "match_scope": match_scope,
            "session_id": normalized_session_id,
            "source_type": normalized_source_type,
            "correlation_id": correlation_id,
            "source_trust_snapshot": trust_score,
            "session_risk_snapshot": session_risk,
        }
        if hash_only:
            result_packet["content_sha256"] = content_sha256
            result_packet["content_length"] = len(clean_text)
        else:
            result_packet["clean_text"] = clean_text

        metadata = {
            "event_id": f"rcv_{time.time_ns()}",
            "event_type": "TELEMETRY_REPORT",
            "source_service": "PerceptionService",
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "user_id": normalized_user_id,
            "session_id": normalized_session_id,
            "actor_id": normalized_user_id,
            "source_type": normalized_source_type,
        }
        if correlation_id:
            metadata["correlation_id"] = str(correlation_id)

        telemetry_payload = {
            "intent": detected_intent,
            "risk_score": final_risk,
            "content_risk": round(base_risk, 2),
            "session_risk": session_risk,
            "final_input_risk": final_risk,
            "confidence_score": confidence,
            "security_indicator": security_indicator,
            "evidence": evidence,
            "matched_signatures": matched_signatures,
            "match_scope": match_scope,
            # Kept for backward-compatible audit readers. The value now
            # represents source trust, not the owner's identity trust.
            "user_trust_snapshot": trust_score,
            "source_trust_snapshot": trust_score,
            "session_risk_snapshot": session_risk,
            "session_risk_component": round(session_risk_component, 2),
            "source_type": normalized_source_type,
            "telemetry_mode": (
                "HASH_ONLY" if hash_only else "FULL"
            ),
        }
        if hash_only:
            telemetry_payload.update(
                {
                    "content_sha256": content_sha256,
                    "content_length": len(clean_text),
                }
            )
        else:
            telemetry_payload["processed_text"] = clean_text

        self.event_bus.publish(
            {
                "metadata": metadata,
                "payload": telemetry_payload,
            }
        )

        print(
            f"👁️ [PERCEPTION] User [{normalized_user_id}] "
            f"| Intent [{detected_intent}] | Risk [{final_risk}/100]"
        )
        return result_packet

    def clear_session(self, user_id: str, session_id: str) -> None:
        key = (
            str(user_id or "unknown_user").strip() or "unknown_user",
            str(session_id or "default_session").strip() or "default_session",
        )
        self.context_histories.pop(key, None)
