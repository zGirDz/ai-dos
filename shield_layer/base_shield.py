from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable


VALID_VERDICTS = {"ALLOW", "REQUEST_APPROVAL", "DENY"}
VERDICT_PRIORITY = {"ALLOW": 0, "REQUEST_APPROVAL": 1, "DENY": 2}


@dataclass(frozen=True)
class ShieldEvaluation:
    verdict: str
    shield_level: int
    shield_name: str
    reason: str
    requirements: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        normalized = str(self.verdict).strip().upper()
        if normalized not in VALID_VERDICTS:
            raise ValueError(f"Invalid shield verdict: {self.verdict}")
        object.__setattr__(self, "verdict", normalized)


class BaseShield(ABC):
    """Common contract for one cumulative shield layer."""

    name = "BASE"
    level = -1

    def __init__(self) -> None:
        self._active = False
        self._activation_context: Dict[str, Any] = {}

    @property
    def is_active(self) -> bool:
        return self._active

    @property
    def activation_context(self) -> Dict[str, Any]:
        return dict(self._activation_context)

    def activate(self, context: Dict[str, Any] | None = None) -> None:
        if self.level < 0:
            raise ValueError("Base shield cannot be activated directly")
        self._activation_context = dict(context or {})
        self._active = True

    def deactivate(self) -> None:
        self._active = False
        self._activation_context = {}

    @abstractmethod
    def evaluate_action(self, action: Dict[str, Any]) -> ShieldEvaluation:
        """Evaluate only the additional rules owned by this layer."""

    def health_check(self) -> bool:
        return self._active and self.level >= 0

    def result(
        self,
        verdict: str,
        reason: str,
        requirements: Dict[str, Any] | None = None,
    ) -> ShieldEvaluation:
        return ShieldEvaluation(
            verdict=verdict,
            shield_level=self.level,
            shield_name=self.name,
            reason=str(reason),
            requirements=dict(requirements or {}),
        )

    @staticmethod
    def combine_verdicts(
        evaluations: Iterable[ShieldEvaluation],
    ) -> str:
        items = list(evaluations)
        if not items:
            return "DENY"
        return max(
            (item.verdict for item in items),
            key=lambda verdict: VERDICT_PRIORITY[verdict],
        )
