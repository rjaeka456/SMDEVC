from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Iterable


def binary_metrics(y_true: Iterable[int], y_pred: Iterable[int]) -> dict[str, object]:
    true = [int(v) for v in y_true]
    pred = [int(v) for v in y_pred]
    if len(true) != len(pred):
        raise ValueError("y_true and y_pred must have equal length")
    tp = sum(1 for a, b in zip(true, pred) if a == 1 and b == 1)
    tn = sum(1 for a, b in zip(true, pred) if a == 0 and b == 0)
    fp = sum(1 for a, b in zip(true, pred) if a == 0 and b == 1)
    fn = sum(1 for a, b in zip(true, pred) if a == 1 and b == 0)
    total = max(1, len(true))

    def div(num: float, den: float) -> float:
        return 0.0 if den == 0 else num / den

    accuracy = div(tp + tn, total)
    precision = div(tp, tp + fp)
    recall = div(tp, tp + fn)
    f1 = div(2 * precision * recall, precision + recall)
    tpr = recall
    tnr = div(tn, tn + fp)
    fpr = div(fp, fp + tn)
    fnr = div(fn, fn + tp)
    balanced_accuracy = (tpr + tnr) / 2
    denom = math.sqrt((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
    mcc = div(tp * tn - fp * fn, denom)
    return {
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "balanced_accuracy": balanced_accuracy,
        "mcc": mcc,
        "tpr": tpr,
        "tnr": tnr,
        "fpr": fpr,
        "fnr": fnr,
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
    }


def write_metric_outputs(method_metrics: dict[str, dict[str, object]], output_dir: Path) -> None:
    pd = __import__("pandas")
    output_dir.mkdir(parents=True, exist_ok=True)
    rows = []
    matrices = {}
    for method, metrics in method_metrics.items():
        row = {"method": method}
        for key, value in metrics.items():
            if key == "confusion_matrix":
                matrices[method] = value
            else:
                row[key] = value
        rows.append(row)
    pd.DataFrame(rows).to_csv(output_dir / "metrics_summary.csv", index=False)
    (output_dir / "confusion_matrices.json").write_text(json.dumps(matrices, ensure_ascii=True, indent=2) + "\n")

