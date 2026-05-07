from __future__ import annotations

from typing import Any, Iterable

from .config import SMDEVCConfig
from .events import Event
from .state_machine import DetectionResult, SMDEVCStateMachine


class SMDEVCDetector:
    """Python evaluation interface for SMDEVC.

    SMDEVC is not trained. It consumes events and produces rule/state-machine
    decisions. Labels may be passed to output rows only after detection.
    """

    def __init__(self, config: SMDEVCConfig | None = None, role_map: dict[str, str] | None = None) -> None:
        self.config = config or SMDEVCConfig()
        self.role_map = role_map or {}
        self.machine = SMDEVCStateMachine(self.config)

    def reset(self) -> None:
        self.machine.reset()

    def predict_event(self, event: Event) -> DetectionResult:
        return self.machine.process(event)

    def predict_row(self, row: dict[str, Any]) -> DetectionResult:
        if not self.role_map and str(row.get("modality", "")).lower() == "network":
            event = Event.from_network_mapping(row)
        else:
            event = Event.from_mapping(row, self.role_map)
        return self.predict_event(event)

    def predict_rows(self, rows: Iterable[dict[str, Any]]) -> list[DetectionResult]:
        return [self.predict_row(row) for row in rows]
