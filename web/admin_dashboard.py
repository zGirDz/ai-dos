from __future__ import annotations

from http import HTTPStatus
from urllib.parse import urlparse

from web.dashboard import DashboardHandler, RUNTIME, WEB_ROOT


class AdminDashboardHandler(DashboardHandler):
    """Giao diện quản trị riêng, mọi dữ liệu nhạy cảm đều cần token."""

    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path in {"/", "/security"}:
            # The HTML shell contains no security state. API data and every
            # mutation remain protected by the admin Bearer token.
            self._serve_file(
                WEB_ROOT / "templates" / "dashboard.html",
                "text/html; charset=utf-8",
            )
        elif path == "/static/styles.css":
            self._serve_file(
                WEB_ROOT / "static" / "styles.css",
                "text/css; charset=utf-8",
            )
        elif path == "/static/app.js":
            self._serve_file(
                WEB_ROOT / "static" / "app.js",
                "application/javascript; charset=utf-8",
            )
        elif path in {"/api/state", "/api/security/state"}:
            if self._require_admin():
                self._send_json(RUNTIME.snapshot())
        elif path == "/api/security/events":
            if not self._require_admin():
                return
            snapshot = RUNTIME.snapshot()
            alerts = [
                event
                for event in snapshot["events"]
                if str(
                    event.get("metadata", {}).get("event_type", "")
                ).upper()
                == "SECURITY_ALERT"
            ]
            self._send_json(
                {"events": snapshot["events"], "security_alerts": alerts}
            )
        elif path == "/api/health":
            self._send_json({"status": "ok", "service": "admin-dashboard"})
        else:
            self._send_json(
                {"error": "Không tìm thấy đường dẫn."},
                HTTPStatus.NOT_FOUND,
            )

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        try:
            if not self._require_admin():
                return
            if path == "/api/simulate":
                result = RUNTIME.simulate(self._read_json_body())
                self._send_json({"ok": True, "result": result})
            elif path == "/api/emergency-reset":
                self._send_json(
                    RUNTIME.emergency_reset(self._read_json_body())
                )
            elif path == "/api/reset":
                RUNTIME.reset_volatile_state()
                self._send_json(
                    {"ok": True, "message": "Đã reset trạng thái runtime."}
                )
            elif path == "/api/reset-redteam":
                RUNTIME.reset_redteam_state()
                self._send_json(
                    {
                        "ok": True,
                        "message": (
                            "Đã reset toàn bộ trạng thái kiểm thử của redteam_lab."
                        ),
                    }
                )
            elif path == "/api/recovery/confirm-owner":
                result = RUNTIME.confirm_owner_recovery(
                    self._read_json_body()
                )
                self._send_json(result)
            else:
                self._send_json(
                    {"error": "Không tìm thấy đường dẫn."},
                    HTTPStatus.NOT_FOUND,
                )
        except ValueError as error:
            self._send_json(
                {"ok": False, "error": str(error)},
                HTTPStatus.BAD_REQUEST,
            )
        except Exception as error:
            print(f"[Admin Dashboard] {error}")
            self._send_json(
                {"ok": False, "error": "Dashboard gặp lỗi nội bộ."},
                HTTPStatus.INTERNAL_SERVER_ERROR,
            )
