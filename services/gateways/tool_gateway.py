from __future__ import annotations

from typing import Any, Callable, Dict, Optional

from services.gateways.guarded_tool_proxy import GuardedToolProxy


class ToolGateway(GuardedToolProxy):
    """Mandatory capability boundary between AI plans and tool adapters.

    Adapters are private and deny-by-default: an action type without an
    explicitly registered adapter cannot execute, even after a Guard ALLOW.
    """

    def __init__(
        self,
        plan_executor,
        adapters: Optional[Dict[str, Callable[..., Any]]] = None,
    ) -> None:
        super().__init__(plan_executor, handlers=adapters)

    @property
    def registered_action_types(self) -> tuple[str, ...]:
        return tuple(sorted(self._handlers))
