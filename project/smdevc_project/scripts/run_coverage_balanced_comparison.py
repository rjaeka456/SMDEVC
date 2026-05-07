from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

from smdevc_project.data.prepare_coverage_balanced import (
    DEFAULT_TEST_SEEDS,
    DEFAULT_TRAIN_SCENARIOS,
    DEFAULT_VAL_SCENARIOS,
    coverage_scenario_ids,
    prepare_coverage_balanced_pipeline,
)
from smdevc_project.evaluation.compare import verify_same_test_groups
from smdevc_project.evaluation.metrics import binary_metrics, write_metric_outputs
from smdevc_project.evaluation.reports import write_comparison_report
from smdevc_project.evaluation.tune_smdevc import tune_smdevc_config
from smdevc_project.scripts.run_comparison import _attach_confusion_matrices, _read_metrics, _read_runtime_rows


def _smdevc_cli_args(config: dict[str, object]) -> list[str]:
    mapping = {
        "enabled_rules": "--enabled-rules",
        "packet_rate_threshold": "--packet-rate-threshold",
        "flow_rate_threshold": "--flow-rate-threshold",
        "new_dst_port_threshold": "--new-dst-port-threshold",
        "new_service_threshold": "--new-service-threshold",
        "connection_rate_threshold": "--connection-rate-threshold",
        "request_rate_threshold": "--request-rate-threshold",
        "active_session_threshold": "--active-session-threshold",
        "min_compliance_windows": "--min-compliance-windows",
        "compliance_threshold": "--compliance-threshold",
        "consecutive_abnormal_threshold": "--consecutive-abnormal-threshold",
    }
    args: list[str] = []
    for key, flag in mapping.items():
        if key in config:
            args.extend([flag, str(config[key])])
    return args


def _seed_from_row(row: object) -> str:
    match = re.search(r"seed(\d+)", str(row))
    return match.group(1) if match else "unknown"


def _write_per_seed_metrics(results_dir: Path, prepared_dir: Path | None = None) -> None:
    pd = __import__("pandas")
    paths = {
        "smdevc": results_dir / "smdevc_predictions.csv",
        "random_forest": results_dir / "random_forest_predictions.csv",
        "xgboost": results_dir / "xgboost_predictions.csv",
        "cnn_lstm": results_dir / "cnn_lstm_predictions.csv",
        "adaptive_random_forest": results_dir / "adaptive_random_forest_predictions.csv",
    }
    role_frame = pd.DataFrame()
    if prepared_dir is not None:
        role_path = prepared_dir / "canonical" / "seeded_test1_10_windows.csv"
        if role_path.exists():
            role_frame = pd.read_csv(role_path)[["sample_id", "window_role"]]
    rows = []
    for method, path in paths.items():
        if not path.exists():
            continue
        df = pd.read_csv(path)
        id_column = "sample_id" if "sample_id" in df.columns else "sequence_id"
        if not role_frame.empty and "sample_id" in df.columns:
            df = df.merge(role_frame, on="sample_id", how="left")
            df = df[df["window_role"].fillna("evaluate").astype(str) == "evaluate"]
        df["seed"] = df[id_column].map(_seed_from_row)
        for seed, group in df.groupby("seed"):
            metrics = binary_metrics(group["y_true"].astype(int), group["y_pred"].astype(int))
            row = {"method": method, "seed": int(seed) if str(seed).isdigit() else seed, "samples": int(len(group))}
            row.update({key: value for key, value in metrics.items() if key != "confusion_matrix"})
            row.update({f"cm_{key}": value for key, value in metrics["confusion_matrix"].items()})
            rows.append(row)
    if rows:
        pd.DataFrame(rows).sort_values(["seed", "method"]).to_csv(results_dir / "per_seed_metrics.csv", index=False)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Compare SMDEVC and baselines using coverage-balanced train/val and seed1-10 held-out test."
    )
    parser.add_argument("--runs-dir", default="runs")
    parser.add_argument("--prepared-dir", default="dataset_prepared_coverage_balanced")
    parser.add_argument("--results-dir", default="results/coverage_balanced_seed1_10_network_only")
    parser.add_argument("--train-scenarios", nargs="+")
    parser.add_argument("--val-scenarios", nargs="+")
    parser.add_argument("--coverage-repeat-start", type=int, default=1)
    parser.add_argument("--coverage-repeat-end", type=int, default=1)
    parser.add_argument("--test-seeds", nargs="+", type=int, default=DEFAULT_TEST_SEEDS)
    parser.add_argument("--window-size-sec", type=float, default=1.0)
    parser.add_argument("--sequence-length", type=int, default=10)
    parser.add_argument("--cnn-epochs", type=int, default=5)
    parser.add_argument("--skip-prepare", action="store_true")
    parser.add_argument("--skip-tune", action="store_true")
    parser.add_argument("--strict-split-check", action="store_true")
    parser.add_argument("--no-empty-pcap-windows", action="store_true")
    args = parser.parse_args()

    prepared_dir = Path(args.prepared_dir)
    results_dir = Path(args.results_dir)
    results_dir.mkdir(parents=True, exist_ok=True)
    train_scenarios = args.train_scenarios or coverage_scenario_ids(
        "train", args.coverage_repeat_start, args.coverage_repeat_end
    )
    val_scenarios = args.val_scenarios or coverage_scenario_ids(
        "val", args.coverage_repeat_start, args.coverage_repeat_end
    )

    if not args.skip_prepare:
        prepare_coverage_balanced_pipeline(
            runs_dir=Path(args.runs_dir),
            output_dir=prepared_dir,
            train_scenarios=train_scenarios,
            val_scenarios=val_scenarios,
            test_seeds=args.test_seeds,
            window_size_sec=args.window_size_sec,
            sequence_length=args.sequence_length,
            include_empty_pcap_windows=not args.no_empty_pcap_windows,
        )

    warnings = verify_same_test_groups(prepared_dir, "network_only", strict=args.strict_split_check)
    if args.skip_tune:
        smdevc_config = {"enabled_rules": "1,2,6", "decision_field": "confirmed_attack"}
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
    write_comparison_report(combined_metrics, results_dir, "coverage_balanced_seed1_10_network_only")
    if runtime_rows:
        pd = __import__("pandas")
        pd.DataFrame(runtime_rows).drop_duplicates(subset=["method"], keep="last").to_csv(
            results_dir / "runtime_summary.csv", index=False
        )
    _write_per_seed_metrics(results_dir, prepared_dir)
    (results_dir / "comparison_warnings.log").write_text("\n".join(warnings) + ("\n" if warnings else ""))
    (results_dir / "experiment_config.json").write_text(
        json.dumps(
            {
                "train_scenarios": args.train_scenarios,
                "val_scenarios": args.val_scenarios,
                "resolved_train_scenarios": train_scenarios,
                "resolved_val_scenarios": val_scenarios,
                "test_seeds": args.test_seeds,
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
