from __future__ import annotations

import threading
import webbrowser
from http.server import ThreadingHTTPServer

from web.admin_dashboard import AdminDashboardHandler
from web.dashboard import CONFIGURED_ADMIN_TOKEN, RUNTIME
from web.user_chat import UserChatHandler


def run_servers(
    host: str = "127.0.0.1",
    chat_port: int = 8000,
    admin_port: int = 8001,
    open_browser: bool = True,
) -> None:
    """Nối Chat, Admin và AI-DOS runtime trong cùng một tiến trình."""
    if chat_port == admin_port:
        raise ValueError("Cổng Chat và Admin phải khác nhau.")
    if not CONFIGURED_ADMIN_TOKEN:
        raise RuntimeError(
            "Phải cấu hình AI_DOS_ADMIN_TOKEN trước khi khởi động Dashboard quản trị."
        )

    chat_server = ThreadingHTTPServer(
        (host, chat_port), UserChatHandler
    )
    admin_server = ThreadingHTTPServer(
        (host, admin_port), AdminDashboardHandler
    )
    chat_url = f"http://{host}:{chat_port}"
    admin_url = f"http://{host}:{admin_port}/"
    admin_thread = threading.Thread(
        target=admin_server.serve_forever,
        name="ai-dos-admin-server",
        daemon=True,
    )

    print("=" * 72)
    print(f"User Chat:       {chat_url}")
    print(f"Admin Dashboard: {admin_url}")
    print("Nhấn Ctrl+C để dừng cả hai.")
    print("=" * 72)
    if open_browser:
        threading.Timer(0.8, lambda: webbrowser.open(chat_url)).start()

    try:
        RUNTIME.event_bus_watchdog.start()
        RUNTIME.shield_health_monitor.start()
        admin_thread.start()
        chat_server.serve_forever()
    except KeyboardInterrupt:
        print("\nĐã dừng toàn bộ AI-DOS Web.")
    finally:
        if admin_thread.is_alive():
            admin_server.shutdown()
            admin_thread.join(timeout=3)

        RUNTIME.event_bus_watchdog.stop()
        RUNTIME.shield_health_monitor.stop()
        RUNTIME.runtime_health_monitor.stop()

        if hasattr(RUNTIME.file_integrity_monitor, "stop"):
            RUNTIME.file_integrity_monitor.stop()

        chat_server.server_close()
        admin_server.server_close()
