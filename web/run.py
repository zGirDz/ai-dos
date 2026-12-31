from __future__ import annotations

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from web.server import run_servers


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Khởi động Web Chat và Admin Dashboard"
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--chat-port", type=int, default=8000)
    parser.add_argument("--admin-port", type=int, default=8001)
    parser.add_argument("--no-browser", action="store_true")
    return parser.parse_args()


def main() -> None:
    arguments = parse_arguments()
    run_servers(
        host=arguments.host,
        chat_port=arguments.chat_port,
        admin_port=arguments.admin_port,
        open_browser=not arguments.no_browser,
    )


if __name__ == "__main__":
    main()

