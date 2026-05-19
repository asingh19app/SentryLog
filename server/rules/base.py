"""
Detection rule base class.

A rule is a stateless callable that takes the full sorted event stream and
returns a list of Alerts. Stateless because we re-run the engine over the
full event set each time — it's simpler to reason about and the volume in
a demo is small. In production this becomes a streaming/windowed engine.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from ..models import Alert, NormalizedEvent


class Rule(ABC):
    rule_id: str
    rule_name: str
    mitre_technique: str | None = None
    description: str = ""

    @abstractmethod
    def evaluate(self, events: list[NormalizedEvent]) -> list[Alert]:
        ...
