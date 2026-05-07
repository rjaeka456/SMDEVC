from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys

from smdevc_project.data.prepare_generated_train_cicevse_network_test import (
    prepare_generated_train_cicevse_network_test,
)
from smdevc_project.data.schema_discovery import DiscoveryOverrides
from smdevc_project.evaluation.compare import verify_same_test_groups
from smdevc_project.evaluation.metrics import binary_metrics, write_metric_outputs
from smdevc_project.evaluation.reports import write_comparison_report
from smdevc_project.evaluation.tune_smdevc import tune_smdevc_config
from smdevc_project.scripts.run_comparison import _attach_confusion_matrices, _read_metrics, _read_runtime_rows
from smdevc_project.scripts.run_coverage_balanced_comparison import _smdevc_cli_args


def _scenario_from_id(value: object) -> str:
    text = str(value)
    for sep in [":w", ":seq"]:
        if sep in text:
            return text.split(sep, 1)[0]
    return text.split(":", 1)[0]


def _write_per_cicevse_scenario_metrics(results_dir: Path) -> None:
    pd = __import__("pandas")
    paths = {
        "smdevc": results_dir / "smdevc_predictions.csv",
        "random_forest": results_dir / "random_forest_predictions.csv",
        "xgboost": results_dir / "xgboost_predictions.csv",
        "cnn_lstm": results_dir / "cnn_lstm_predictions.csv",
        "adaptive_random_forest": results_dir / "adaptive_random_forest_predictions.csv",
    }
    rows = []
    for method, path in paths.items():
        if not path.exists():
            continue
        df = pd.read_csv(path)
        id_column = "sample_id" if "sample_id" in df.columns else "sequence_id"
        df["scenario_run_id"] = df[id_column].map(_scenario_from_id)
        for scenario, group in df.groupby("scenario_run_id", sort=True):
            metrics = binary_metrics(group["y_true"].astype(int), group["y_pred"].astype(int))
            row = {"method": method, "scenario_run_id": scenario, "samples": int(len(group))}
            row.update({key: value for key, value in metrics.items() if key != "confusion_matrix"})
            row.update({f"cm_{key}": value for key, value in metrics["confusion_matrix"].items()})
            rows.append(row)
    if rows:
        pd.DataFrame(rows).sort_values(["scenario_run_id", "method"]).to_csv(
            results_dir / "per_cicevse_scenario_metrics.csv", index=False
        )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Train on generated SMDEVC data and test on CICEVSE2024 Network Traffic."
    )
    parser.add_argument("--generated-prepared-dir", default="dataset_prepared_flow_stats_cnnfix_seq10")
    parser.add_argument("--origin", default="/home/hoon/smdevc/dataset_origin")
    parser.add_argument("--prepared-dir", default="dataset_prepared_generated_train_cicevse_network_test")
    parser.add_argument("--results-dir", default="results/generated_train_cicevse_network_test")
    parser.add_argument("--window-size-sec", type=float, default=1.0)
    parser.add_argument("--sequence-length", type=int, default=10)
    parser.add_argument("--cnn-epochs", type=int, default=5)
    parser.add_argument("--skip-prepare", action="store_true")
    parser.add_argument("--skip-tune", action="store_true")
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--strict-split-check", action="store_true")
    parser.add_argument("--network-timestamp-col", default="bidirectional_first_seen_ms")
    parser.add_argument("--network-src-port-col", default="src_port")
    parser.add_argument("--network-dst-port-col", default="dst_port")
    parser.add_argument("--network-protocol-col", default="protocol")
    parser.add_argument("--network-service-col", default="application_name")
    args = parser.parse_args()

    prepared_dir = Path(args.prepared_dir)
    results_dir = Path(args.results_dir)
    results_dir.mkdir(parents=True, exist_ok=True)
    overrides = DiscoveryOverrides(
        network_timestamp_col=args.network_timestamp_col,
        network_src_port_col=args.network_src_port_col,
        network_dst_port_col=args.network_dst_port_col,
        network_protocol_col=args.network_protocol_col,
        network_service_col=args.network_service_col,
    )
    if not args.skip_prepare:
        prepare_generated_train_cicevse_network_test(
            generated_prepared_dir=Path(args.generated_prepared_dir),
            origin=Path(args.origin),
            output_dir=prepared_dir,
            overrides=overrides,
            strict=args.strict,
            window_size_sec=args.window_size_sec,
            sequence_length=args.sequence_length,
        )

    warnings = verify_same_test_groups(prepared_dir, "network_only", strict=args.strict_split_check)
    if args.skip_tune:
        smdevc_config = {"enabled_rules": "1,2,3,4,5,6,7,8,9,10,12", "decision_field": "raw_abnormal"}
    else:
        smdevc_config = tune_smdevc_config(prepared_dir, "network_only", results_dir)

    subprocess.run(
        [
            sys.executable,
            "-m",
            "smdevc_project.scripts.evaluate_smdevc",
            "--prepared-dir",
            str(prepared_dir),
            "--track",
            "network_only",
            "--output-dir",
            str(results_dir),
            "--decision-field",
            str(smdevc_config.get("decision_field", "raw_abnormal")),
            *_smdevc_cli_args(smdevc_config),
        ],
        check=True,
    )
    combined_metrics = _read_metrics(results_dir / "metrics_summary.csv", "smdevc")
    _attach_confusion_matrices(combined_metrics, results_dir / "confusion_matrices.json")
    runtime_rows = _read_runtime_rows(results_dir / "runtime_summary.csv")

    subprocess.run(
        [
            sys.executable,
            "-m",
            "smdevc_project.scripts.evaluate_baselines",
            "--prepared-dir",
            str(prepared_dir),
            "--track",
            "network_only",
            "--models",
            "random_forest",
            "xgboost",
            "cnn_lstm",
            "adaptive_random_forest",
            "--cnn-epochs",
            str(args.cnn_epochs),
            "--output-dir",
            str(results_dir),
        ],
        check=True,
    )
    baseline_metrics = _read_metrics(results_dir / "metrics_summary.csv", "network_only")
    _attach_confusion_matrices(baseline_metrics, results_dir / "confusion_matrices.json")
    combined_metrics.update(baseline_metrics)
    runtime_rows.extend(_read_runtime_rows(results_dir / "runtime_summary.csv"))

    write_metric_outputs(combined_metrics, results_dir)
    write_comparison_report(combined_metrics, results_dir, "generated_train_cicevse_network_test")
    if runtime_rows:
        pd = __import__("pandas")
        pd.DataFrame(runtime_rows).drop_duplicates(subset=["method"], keep="last").to_csv(
            results_dir / "runtime_summary.csv", index=False
        )
    _write_per_cicevse_scenario_metrics(results_dir)
    (results_dir / "comparison_warnings.log").write_text("\n".join(warnings) + ("\n" if warnings else ""))
    (results_dir / "experiment_config.json").write_text(
        json.dumps(
            {
                "generated_prepared_dir": args.generated_prepared_dir,
                "origin": args.origin,
                "window_size_sec": args.window_size_sec,
                "sequence_length": args.sequence_length,
                "smdevc_config": smdevc_config,
                "warnings": warnings,
            },
            ensure_ascii=True,
            indent=2,
        )
        + "\n"
    )
    print({"methods": sorted(combined_metrics), "warnings": warnings, "results_dir": str(results_dir)})


if __name__ == "__main__":
    main()
