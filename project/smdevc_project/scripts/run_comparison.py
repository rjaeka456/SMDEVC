from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys

from smdevc_project.evaluation.compare import verify_same_test_groups
from smdevc_project.evaluation.metrics import write_metric_outputs
from smdevc_project.evaluation.reports import write_comparison_report


def _read_metrics(path: Path, prefix: str) -> dict[str, dict[str, object]]:
    pd = __import__("pandas")
    if not path.exists():
        return {}
    df = pd.read_csv(path)
    result = {}
    for _, row in df.iterrows():
        method = str(row.get("method", prefix))
        values = row.to_dict()
        values.pop("method", None)
        result[method] = values
    return result


def _read_json(path: Path) -> dict[str, object]:
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text())
    except json.JSONDecodeError:
        return {}


def _attach_confusion_matrices(metrics: dict[str, dict[str, object]], path: Path) -> None:
    matrices = _read_json(path)
    for method, matrix in matrices.items():
        if method in metrics:
            metrics[method]["confusion_matrix"] = matrix


def _read_runtime_rows(path: Path) -> list[dict[str, object]]:
    pd = __import__("pandas")
    if not path.exists():
        return []
    return pd.read_csv(path).to_dict(orient="records")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run SMDEVC and baseline comparison on the same test split.")
    parser.add_argument("--prepared-dir", default="dataset_prepared")
    parser.add_argument("--track", choices=["network_only", "multimodal", "host_kernel", "power_only"], default="network_only")
    parser.add_argument(
        "--models",
        nargs="+",
        default=["smdevc", "random_forest", "xgboost", "cnn_lstm", "adaptive_random_forest"],
    )
    parser.add_argument("--strict-split-check", action="store_true")
    parser.add_argument("--output-dir", default="results/comparison_network_only")
    parser.add_argument("--cnn-epochs", type=int, default=5)
    parser.add_argument("--smdevc-decision-field", choices=["confirmed_attack", "raw_abnormal"], default="confirmed_attack")
    args = parser.parse_args()
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    warnings = verify_same_test_groups(Path(args.prepared_dir), args.track, strict=args.strict_split_check)
    combined_metrics = {}
    runtime_rows = []
    if "smdevc" in args.models:
        subprocess.run(
            [
                sys.executable,
                "-m",
                "smdevc_project.scripts.evaluate_smdevc",
                "--prepared-dir",
                args.prepared_dir,
                "--track",
                args.track,
                "--output-dir",
                str(output_dir),
                "--decision-field",
                args.smdevc_decision_field,
            ],
            check=True,
        )
        smdevc_metrics = _read_metrics(output_dir / "metrics_summary.csv", "smdevc")
        _attach_confusion_matrices(smdevc_metrics, output_dir / "confusion_matrices.json")
        combined_metrics.update(smdevc_metrics)
        runtime_rows.extend(_read_runtime_rows(output_dir / "runtime_summary.csv"))
    baseline_models = [model for model in args.models if model != "smdevc"]
    if baseline_models:
        subprocess.run(
            [
                sys.executable,
                "-m",
                "smdevc_project.scripts.evaluate_baselines",
                "--prepared-dir",
                args.prepared_dir,
                "--track",
                args.track,
                "--models",
                *baseline_models,
                "--cnn-epochs",
                str(args.cnn_epochs),
                "--output-dir",
                str(output_dir),
            ],
            check=True,
        )
        baseline_metrics = _read_metrics(output_dir / "metrics_summary.csv", args.track)
        _attach_confusion_matrices(baseline_metrics, output_dir / "confusion_matrices.json")
        combined_metrics.update(baseline_metrics)
        runtime_rows.extend(_read_runtime_rows(output_dir / "runtime_summary.csv"))
    metrics = combined_metrics
    if metrics:
        write_metric_outputs(metrics, output_dir)
        write_comparison_report(metrics, output_dir, args.track)
    if runtime_rows:
        pd = __import__("pandas")
        pd.DataFrame(runtime_rows).drop_duplicates(subset=["method"], keep="last").to_csv(
            output_dir / "runtime_summary.csv", index=False
        )
    (output_dir / "comparison_warnings.log").write_text("\n".join(warnings) + ("\n" if warnings else ""))
    print({"methods": sorted(metrics), "warnings": warnings})


if __name__ == "__main__":
    main()
