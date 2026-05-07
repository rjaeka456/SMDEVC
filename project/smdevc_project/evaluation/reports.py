from __future__ import annotations

from pathlib import Path
from typing import Any


def write_comparison_report(metrics: dict[str, dict[str, Any]], output_dir: Path, track: str) -> None:
    lines = [
        f"# SMDEVC Comparison Report ({track})",
        "",
        "All methods are evaluated on the same prepared test split.",
        "",
        "| Method | Accuracy | Precision | Recall | F1 | Balanced Acc. | MCC |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for method, row in sorted(metrics.items()):
        lines.append(
            "| {method} | {accuracy:.4f} | {precision:.4f} | {recall:.4f} | {f1:.4f} | {ba:.4f} | {mcc:.4f} |".format(
                method=method,
                accuracy=float(row.get("accuracy", 0.0)),
                precision=float(row.get("precision", 0.0)),
                recall=float(row.get("recall", 0.0)),
                f1=float(row.get("f1_score", 0.0)),
                ba=float(row.get("balanced_accuracy", 0.0)),
                mcc=float(row.get("mcc", 0.0)),
            )
        )
    lines.extend(
        [
            "",
            "SMDEVC is a deterministic specification-based detector, not a trained classifier.",
            "For SMDEVC, `true` in rule outputs means a rule violation and abnormal evidence.",
        ]
    )
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "comparison_report.md").write_text("\n".join(lines) + "\n")

