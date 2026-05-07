from __future__ import annotations

from dataclasses import dataclass, field
import math

from .config import ComplianceConfig


@dataclass
class ComplianceWindow:
    window_id: str
    n: int = 0
    benign: int = 0
    abnormal: int = 0

    @property
    def compliance(self) -> float:
        if self.n == 0:
            return 1.0
        return self.benign / self.n


@dataclass
class ComplianceFeedback:
    config: ComplianceConfig = field(default_factory=ComplianceConfig)
    closed_history: list[float] = field(default_factory=list)
    closed_windows: set[str] = field(default_factory=set)
    active: ComplianceWindow | None = None
    beta_hat: float | None = None
    mean_compliance: float = 1.0
    _beta_denom: float = 0.0

    def observe(self, window_id: str, raw_abnormal: bool) -> None:
        if self.active is None:
            self.active = ComplianceWindow(window_id=window_id)
        if self.active.window_id != window_id:
            self.close_active()
            self.active = ComplianceWindow(window_id=window_id)
        self.active.n += 1
        if raw_abnormal:
            self.active.abnormal += 1
        else:
            self.active.benign += 1

    def close_active(self) -> float | None:
        if self.active is None:
            return None
        if self.active.window_id in self.closed_windows:
            return None
        compliance = self.active.compliance
        self.closed_history.append(compliance)
        self.closed_windows.add(self.active.window_id)
        eps = self.config.epsilon
        clipped = min(max(compliance, eps), 1.0 - eps)
        self._beta_denom += math.log(1.0 / (1.0 - clipped))
        self._update_beta()
        return compliance

    def _update_beta(self) -> None:
        p = len(self.closed_history)
        if p == 0:
            self.beta_hat = None
            self.mean_compliance = 1.0
            return
        denom = self._beta_denom
        if denom <= 0.0 or not math.isfinite(denom):
            self.beta_hat = None
            self.mean_compliance = 1.0
            return
        self.beta_hat = p / denom
        self.mean_compliance = 1.0 / (1.0 + self.beta_hat)
        if not math.isfinite(self.mean_compliance):
            self.mean_compliance = 1.0

    def can_confirm(self) -> bool:
        return len(self.closed_history) >= self.config.min_compliance_windows

    def compliance_confirms_attack(self) -> bool:
        return self.can_confirm() and self.mean_compliance < self.config.compliance_threshold

    def active_compliance(self) -> float:
        if self.active is None:
            return 1.0
        return self.active.compliance
