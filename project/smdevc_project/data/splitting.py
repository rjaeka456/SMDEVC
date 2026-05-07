from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass
class SplitAssignment:
    group_id: str
    split: str
    group_start: float | None
    group_size: int


def assign_group_splits(
    groups: list[tuple[str, float | None, int]],
    val_ratio: float,
    test_ratio: float,
) -> list[SplitAssignment]:
    if not groups:
        return []
    ordered = sorted(groups, key=lambda row: (row[1] is None, row[1] if row[1] is not None else 0.0, row[0]))
    n = len(ordered)
    test_count = max(1, round(n * test_ratio)) if n >= 3 else max(1, n // 3)
    val_count = max(1, round(n * val_ratio)) if n >= 4 else (1 if n >= 3 else 0)
    train_count = max(0, n - val_count - test_count)
    if train_count == 0 and n > 1:
        train_count = 1
        if val_count > 0:
            val_count -= 1
        else:
            test_count -= 1
    assignments: list[SplitAssignment] = []
    for index, (group_id, start, size) in enumerate(ordered):
        if index < train_count:
            split = "train"
        elif index < train_count + val_count:
            split = "val"
        else:
            split = "test"
        assignments.append(SplitAssignment(group_id, split, start, size))
    return assignments


def assert_no_group_leakage(rows: list[dict[str, Any]], group_col: str = "scenario_run_id", split_col: str = "split") -> None:
    seen: dict[str, set[str]] = {}
    for row in rows:
        group = str(row[group_col])
        split = str(row[split_col])
        seen.setdefault(group, set()).add(split)
    leaked = {group: splits for group, splits in seen.items() if len(splits) > 1}
    if leaked:
        raise AssertionError(f"Group leakage detected: {leaked}")

