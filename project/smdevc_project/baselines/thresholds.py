from __future__ import annotations

from typing import Iterable

from smdevc_project.evaluation.metrics import binary_metrics


def tune_threshold_for_recall(
    y_true: Iterable[int],
    scores: Iterable[float],
    target_recall: float = 0.95,
) -> tuple[float, dict[str, object]]:
    y_list = [int(value) for value in y_true]
    score_list = [float(value) for value in scores]
    if not score_list:
        return 0.5, {}
    candidates = sorted(set(score_list + [0.0, 0.5, 1.0]))
    best_threshold = 0.5
    best_metrics: dict[str, object] = {}
    best_rank = (-1, -1.0, -1.0, -1.0)
    for threshold in candidates:
        pred = [int(score >= threshold) for score in score_list]
        metrics = binary_metrics(y_list, pred)
        target_met = float(metrics["recall"]) >= target_recall
        rank = (
            int(target_met),
            float(metrics["f1_score"] if target_met else metrics["recall"]),
            float(metrics["balanced_accuracy"]),
            float(metrics["mcc"]),
        )
        if rank > best_rank:
            best_rank = rank
            best_threshold = threshold
            best_metrics = metrics
    return best_threshold, best_metrics


def tune_threshold_for_f1(
    y_true: Iterable[int],
    scores: Iterable[float],
) -> tuple[float, dict[str, object]]:
    y_list = [int(value) for value in y_true]
    score_list = [float(value) for value in scores]
    if not score_list:
        return 0.5, {}
    candidates = sorted(set(score_list + [0.0, 0.5, 1.0]))
    best_threshold = 0.5
    best_metrics: dict[str, object] = {}
    best_rank = (-1.0, -1.0, -1.0, -1.0)
    for threshold in candidates:
        pred = [int(score >= threshold) for score in score_list]
        metrics = binary_metrics(y_list, pred)
        rank = (
            float(metrics["f1_score"]),
            float(metrics["mcc"]),
            float(metrics["balanced_accuracy"]),
            float(metrics["recall"]),
        )
        if rank > best_rank:
            best_rank = rank
            best_threshold = threshold
            best_metrics = metrics
    return best_threshold, best_metrics
