from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys
import time
from typing import Any

from smdevc_project.data.prepare_power_consumption import prepare_power_consumption_dataset
from smdevc_project.evaluation.compare import verify_same_test_groups
from smdevc_project.evaluation.metrics import binary_metrics, write_metric_outputs
from smdevc_project.evaluation.reports import write_comparison_report
from smdevc_project.scripts.run_comparison import _attach_confusion_matrices, _read_metrics, _read_runtime_rows
from smdevc_project.smdevc import SMDEVCDetector
from smdevc_project.smdevc.config import ComplianceConfig, RuleThresholds, SMDEVCConfig


POWER_RULES = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12]


def _power_config(power_threshold: float) -> SMDEVCConfig:
    thresholds = RuleThresholds()
    thresholds.power_deviation_threshold = float(power_threshold)
    compliance = ComplianceConfig(min_compliance_windows=999, consecutive_abnormal_threshold=999)
    return SMDEVCConfig(
        thresholds=thresholds,
        compliance=compliance,
        enabled_rules=set(POWER_RULES),
    )


def _predict_frame(frame: Any, labels: Any, config: SMDEVCConfig, decision_field: str) -> tuple[list[int], list[int], float]:
    label_map = dict(zip(labels["sample_id"].astype(str), labels["binary_label"].astype(int)))
    detector = SMDEVCDetector(config)
    ordered = frame.sort_values(["scenario_run_id", "timestamp", "sample_id"], na_position="last")
    y_true: list[int] = []
    y_pred: list[int] = []
    previous_scenario = None
    start = time.perf_counter()
    for _, row in ordered.iterrows():
        row_dict = row.to_dict()
        scenario = row_dict.get("scenario_run_id")
        if previous_scenario is not None and scenario != previous_scenario:
            detector.reset()
        previous_scenario = scenario
        result = detector.predict_row(row_dict)
        y_true.append(int(label_map.get(str(row_dict.get("sample_id", "")), 0)))
        y_pred.append(int(getattr(result, decision_field)))
    elapsed = time.perf_counter() - start
    return y_true, y_pred, elapsed / max(1, len(y_pred))


def _predict_power_vectorized(frame: Any, labels: Any, threshold: float, decision_field: str) -> tuple[list[int], list[int], float]:
    label_map = dict(zip(labels["sample_id"].astype(str), labels["binary_label"].astype(int)))
    ordered = frame.sort_values(["scenario_run_id", "timestamp", "sample_id"], na_position="last").copy()
    start = time.perf_counter()
    score = __import__("pandas").to_numeric(ordered["power_deviation_score"], errors="coerce").fillna(0.0)
    if "power_spike_proxy" in ordered.columns:
        spike = ordered["power_spike_proxy"]
        if spike.dtype == object:
            spike = spike.astype(str).str.lower().isin({"1", "true", "yes"})
        else:
            spike = spike.fillna(False).astype(bool)
    else:
        spike = False
    raw_abnormal = (score > threshold) | spike
    if decision_field == "confirmed_attack":
        pred = raw_abnormal.groupby(ordered["scenario_run_id"].astype(str), sort=False).cummax()
    else:
        pred = raw_abnormal
    y_true = [int(label_map.get(str(sample_id), 0)) for sample_id in ordered["sample_id"]]
    y_pred = [int(value) for value in pred]
    elapsed = time.perf_counter() - start
    return y_true, y_pred, elapsed / max(1, len(y_pred))


def _candidate_thresholds(values: Any) -> list[float]:
    base = [0.75, 1.0, 1.25, 1.5, 2.0, 2.5, 3.0, 4.0, 5.0, 6.0, 8.0, 10.0, 12.0, 15.0]
    quantiles = [float(values.quantile(q)) for q in [0.30, 0.50, 0.65, 0.75, 0.85, 0.90, 0.95, 0.975, 0.99]]
    return sorted({round(value, 6) for value in base + quantiles if value == value and value >= 0.0})


def _tune_smdevc(
    prepared_dir: Path,
    output_dir: Path,
    recall_target: float,
    min_tnr: float,
) -> dict[str, Any]:
    pd = __import__("pandas")
    tune_dir = prepared_dir / "smdevc" / "power_only"
    frame = pd.read_csv(tune_dir / "tune.csv")
    labels = pd.read_csv(tune_dir / "tune_labels.csv")
    candidates = _candidate_thresholds(frame["power_deviation_score"])
    rows = []
    best_payload: dict[str, Any] | None = None
    best_ranking = None
    for threshold in candidates:
        for decision_field in ["raw_abnormal"]:
            y_true, y_pred, avg_infer = _predict_power_vectorized(frame, labels, threshold, decision_field)
            metrics = binary_metrics(y_true, y_pred)
            metrics["avg_inference_time_sec"] = avg_infer
            row = {
                "enabled_rules": ",".join(map(str, POWER_RULES)),
                "decision_field": decision_field,
                "power_deviation_threshold": threshold,
                **{key: value for key, value in metrics.items() if key != "confusion_matrix"},
                "confusion_matrix": json.dumps(metrics["confusion_matrix"], sort_keys=True),
            }
            rows.append(row)
            target_met = float(metrics["recall"]) >= recall_target and float(metrics["tnr"]) >= min_tnr
            ranking = (
                int(target_met),
                float(metrics["f1_score"]),
                float(metrics["balanced_accuracy"]),
                float(metrics["mcc"]),
            )
            if best_ranking is None or ranking > best_ranking:
                best_ranking = ranking
                best_payload = {
                    "enabled_rules": ",".join(map(str, POWER_RULES)),
                    "decision_field": decision_field,
                    "power_deviation_threshold": threshold,
                    "min_compliance_windows": 999,
                    "consecutive_abnormal_threshold": 999,
                    "selection_objective": {
                        "recall_target": recall_target,
                        "min_tnr": min_tnr,
                        "ranking": "target_met, f1_score, balanced_accuracy, mcc",
                    },
                    "metrics": metrics,
                }
    if best_payload is None:
        raise SystemExit("No SMDEVC power tuning candidates were evaluated.")
    output_dir.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(rows).sort_values(["balanced_accuracy", "f1_score", "mcc"], ascending=False).to_csv(
        output_dir / "power_smdevc_tuning_candidates.csv", index=False
    )
    (output_dir / "power_smdevc_tuned_config.json").write_text(
        json.dumps(best_payload, ensure_ascii=True, indent=2) + "\n"
    )
    return best_payload


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Prepare CICEVSE2024 power data and compare SMDEVC/RF/XGBoost/CNN-LSTM/ARF."
    )
    parser.add_argument("--origin", default="/home/hoon/smdevc/dataset_origin")
    parser.add_argument("--prepared-dir", default="dataset_prepared_power_only")
    parser.add_argument("--output-dir", default="results/power_only_comparison")
    parser.add_argument("--val-ratio", type=float, default=0.15)
    parser.add_argument("--test-ratio", type=float, default=0.20)
    parser.add_argument("--group-size", type=int, default=600)
    parser.add_argument("--sequence-length", type=int, default=10)
    parser.add_argument("--split-seed", type=int, default=42)
    parser.add_argument("--cnn-epochs", type=int, default=8)
    parser.add_argument("--smdevc-recall-target", type=float, default=0.98)
    parser.add_argument("--smdevc-min-tnr", type=float, default=0.15)
    parser.add_argument("--skip-prepare", action="store_true")
    parser.add_argument("--strict-split-check", action="store_true")
    args = parser.parse_args()

    prepared_dir = Path(args.prepared_dir)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    if not args.skip_prepare:
        prepare_power_consumption_dataset(
            origin=Path(args.origin),
            output_dir=prepared_dir,
            val_ratio=args.val_ratio,
            test_ratio=args.test_ratio,
            group_size=args.group_size,
            sequence_length=args.sequence_length,
            split_seed=args.split_seed,
        )
    warnings = verify_same_test_groups(prepared_dir, "power_only", strict=args.strict_split_check)
    smdevc_config = _tune_smdevc(
        prepared_dir,
        output_dir,
        recall_target=args.smdevc_recall_target,
        min_tnr=args.smdevc_min_tnr,
    )
    subprocess.run(
        [
            sys.executable,
            "-m",
            "smdevc_project.scripts.evaluate_smdevc",
            "--prepared-dir",
            str(prepared_dir),
            "--track",
            "power_only",
            "--output-dir",
            str(output_dir),
            "--decision-field",
            str(smdevc_config["decision_field"]),
            "--enabled-rules",
            str(smdevc_config["enabled_rules"]),
            "--power-deviation-threshold",
            str(smdevc_config["power_deviation_threshold"]),
            "--min-compliance-windows",
            str(smdevc_config["min_compliance_windows"]),
            "--consecutive-abnormal-threshold",
            str(smdevc_config["consecutive_abnormal_threshold"]),
        ],
        check=True,
    )
    combined_metrics = _read_metrics(output_dir / "metrics_summary.csv", "smdevc")
    _attach_confusion_matrices(combined_metrics, output_dir / "confusion_matrices.json")
    runtime_rows = _read_runtime_rows(output_dir / "runtime_summary.csv")
    subprocess.run(
        [
            sys.executable,
            "-m",
            "smdevc_project.scripts.evaluate_baselines",
            "--prepared-dir",
            str(prepared_dir),
            "--track",
            "power_only",
            "--models",
            "random_forest",
            "xgboost",
            "cnn_lstm",
            "adaptive_random_forest",
            "--cnn-epochs",
            str(args.cnn_epochs),
            "--output-dir",
            str(output_dir),
        ],
        check=True,
    )
    baseline_metrics = _read_metrics(output_dir / "metrics_summary.csv", "power_only")
    _attach_confusion_matrices(baseline_metrics, output_dir / "confusion_matrices.json")
    combined_metrics.update(baseline_metrics)
    runtime_rows.extend(_read_runtime_rows(output_dir / "runtime_summary.csv"))
    write_metric_outputs(combined_metrics, output_dir)
    write_comparison_report(combined_metrics, output_dir, "power_only")
    pd = __import__("pandas")
    pd.DataFrame(runtime_rows).drop_duplicates(subset=["method"], keep="last").to_csv(
        output_dir / "runtime_summary.csv", index=False
    )
    (output_dir / "comparison_warnings.log").write_text("\n".join(warnings) + ("\n" if warnings else ""))
    print({"methods": sorted(combined_metrics), "warnings": warnings, "smdevc_config": smdevc_config})


if __name__ == "__main__":
    main()
