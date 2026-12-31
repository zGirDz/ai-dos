from __future__ import annotations

from http import HTTPStatus
from urllib.parse import urlparse

from web.dashboard import DashboardHandler, RUNTIME, WEB_ROOT


OWNER_ID = "personal_owner"
OWNER_SOURCE_TYPE = "OWNER_INPUT"


class UserChatHandler(DashboardHandler):
    """Web Chat dành riêng cho chủ sở hữu AI cá nhân."""

    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        files = {
            "/": ("templates/chat.html", "text/html; charset=utf-8"),
            "/static/chat.css": ("static/chat.css", "text/css; charset=utf-8"),
            "/static/chat.js": (
                "static/chat.js",
                "application/javascript; charset=utf-8",
            ),
        }
        if path in files:
            relative_path, content_type = files[path]
            self._serve_file(WEB_ROOT / relative_path, content_type)
        elif path in {"/api/state", "/api/security/state"}:
            self._send_json(RUNTIME.snapshot())
        elif path == "/api/health":
            self._send_json(
                {
                    "status": "ok",
                    "service": "personal-ai-chat",
                    "actor_id": OWNER_ID,
                }
            )
        else:
            self._send_json(
                {"error": "Không tìm thấy đường dẫn."},
                HTTPStatus.NOT_FOUND,
            )

    def do_POST(self) -> None:  # noqa: N802
        try:
            if urlparse(self.path).path != "/api/chat":
                self._send_json(
                    {"error": "Không tìm thấy đường dẫn."},
                    HTTPStatus.NOT_FOUND,
                )
                return

            payload = self._read_json_body()
            # Không tin actor/source do client gửi. Đây luôn là chủ sở hữu.
            payload["user_id"] = OWNER_ID
            payload["source_type"] = OWNER_SOURCE_TYPE
            self._send_json(RUNTIME.chat(payload))
        except ValueError as error:
            self._send_json(
                {"ok": False, "error": str(error)},
                HTTPStatus.BAD_REQUEST,
            )
        except Exception as error:
            print(f"[Personal AI Chat] {error}")
            self._send_json(
                {
                    "ok": False,
                    "error": "Dịch vụ chat gặp lỗi nội bộ.",
                },
                HTTPStatus.INTERNAL_SERVER_ERROR,
            )

