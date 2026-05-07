from __future__ import annotations

from .rules import RuleSignal


def asi_bit(rule_id: int) -> int:
    if rule_id < 1:
        raise ValueError("rule_id must be one-based")
    return 1 << (rule_id - 1)


def build_asi(signals: list[RuleSignal]) -> int:
    value = 0
    for signal in signals:
        if signal.violation:
            value |= asi_bit(signal.rule_id)
    return value


def violated_rule_ids(signals: list[RuleSignal]) -> list[str]:
    return [f"BR-{signal.rule_id}" for signal in signals if signal.violation]

