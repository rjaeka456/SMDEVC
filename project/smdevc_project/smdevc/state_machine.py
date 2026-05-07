from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import math
from typing import Any

from .asi import build_asi, violated_rule_ids
from .compliance import ComplianceFeedback
from .config import SMDEVCConfig
from .events import Event
from .rules import BehaviorRuleEngine, RuleSignal


class DetectorState(str, Enum):
    INIT = "INIT"
    MONITORING = "MONITORING"
    NORMAL = "NORMAL"
    SUSPICIOUS = "SUSPICIOUS"
    ATTACK_CONFIRMED = "ATTACK_CONFIRMED"


@dataclass
class DetectionResult:
    sample_id: str
    station_id: str
    scenario_run_id: str
    state: DetectorState
    raw_abnormal: bool
    confirmed_attack: bool
    ASI: int
    violated_rules: list[str]
    window_compliance: float
    mean_compliance: float
    beta_hat: float | None
    explanation: str
    rule_signals: list[RuleSignal]

    def to_row(self, y_true: int | None = None) -> dict[str, Any]:
        return {
            "sample_id": self.sample_id,
            "station_id": self.station_id,
            "scenario_run_id": self.scenario_run_id,
            "y_true": "" if y_true is None else y_true,
            "y_pred": int(self.confirmed_attack),
            "raw_abnormal": int(self.raw_abnormal),
            "confirmed_attack": int(self.confirmed_attack),
            "ASI": self.ASI,
            "violated_rules": "|".join(self.violated_rules),
            "window_compliance": self.window_compliance,
            "mean_compliance": self.mean_compliance,
            "beta_hat": "" if self.beta_hat is None else self.beta_hat,
            "explanation": self.explanation,
        }


class SMDEVCStateMachine:
    def __init__(self, config: SMDEVCConfig | None = None) -> None:
        self.config = config or SMDEVCConfig()
        self.state = DetectorState.INIT
        self.rules = BehaviorRuleEngine(self.config)
        self.compliance = ComplianceFeedback(self.config.compliance)
        self.consecutive_abnormal_windows = 0
        self.last_window_id: str | None = None

    def reset(self) -> None:
        self.__init__(self.config)

    def _window_id(self, event: Event) -> str:
        timestamp = event.timestamp if event.timestamp is not None else 0.0
        size = max(self.config.compliance.window_size_sec, 1e-9)
        index = math.floor(timestamp / size)
        session = event.effective_session_id
        return f"{session}:{index}"

    def process(self, event: Event) -> DetectionResult:
        if self.state == DetectorState.INIT:
            self.state = DetectorState.MONITORING

        signals = self.rules.evaluate_all(event)
        asi = build_asi(signals)
        violated = violated_rule_ids(signals)
        raw_abnormal = any(signal.violation for signal in signals)
        window_id = self._window_id(event)
        previous_window = self.last_window_id
        if previous_window is not None and previous_window != window_id:
            closed = self.compliance.close_active()
            if closed is not None:
                if closed < self.config.compliance.compliance_threshold:
                    self.consecutive_abnormal_windows += 1
                else:
                    self.consecutive_abnormal_windows = 0
        self.last_window_id = window_id
        self.compliance.observe(window_id, raw_abnormal)

        confirmed_by_compliance = self.compliance.compliance_confirms_attack()
        confirmed_by_consecutive = (
            self.consecutive_abnormal_windows >= self.config.compliance.consecutive_abnormal_threshold
        )
        confirmed_attack = (
            self.state == DetectorState.ATTACK_CONFIRMED
            or confirmed_by_compliance
            or confirmed_by_consecutive
        )

        if self.state == DetectorState.ATTACK_CONFIRMED:
            pass
        elif confirmed_attack:
            self.state = DetectorState.ATTACK_CONFIRMED
        elif raw_abnormal:
            self.state = DetectorState.SUSPICIOUS
        elif self.state == DetectorState.SUSPICIOUS:
            if self.compliance.mean_compliance >= self.config.compliance.recovery_threshold:
                self.state = DetectorState.NORMAL
        else:
            self.state = DetectorState.NORMAL

        reasons = [signal.reason for signal in signals if signal.violation]
        if confirmed_by_compliance:
            reasons.append("confirmed by beta compliance")
        elif confirmed_by_consecutive:
            reasons.append("confirmed by consecutive abnormal windows")
        explanation = "; ".join(reasons) if reasons else "No applicable behavior rule is violated"

        return DetectionResult(
            sample_id=event.sample_id or "",
            station_id=event.station_id or "UNKNOWN",
            scenario_run_id=event.scenario_run_id or "",
            state=self.state,
            raw_abnormal=raw_abnormal,
            confirmed_attack=self.state == DetectorState.ATTACK_CONFIRMED,
            ASI=asi,
            violated_rules=violated,
            window_compliance=self.compliance.active_compliance(),
            mean_compliance=self.compliance.mean_compliance,
            beta_hat=self.compliance.beta_hat,
            explanation=explanation,
            rule_signals=signals,
        )
