from __future__ import annotations

import argparse
from pathlib import Path
import time

from smdevc_project.evaluation.metrics import binary_metrics, write_metric_outputs
from smdevc_project.native import NativeSMDEVCDetector
from smdevc_project.scripts.evaluate_smdevc import _build_config


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate the native C SMDEVC detector on a prepared test set.")
    parser.add_argument("--prepared-dir", default="dataset_prepared")
    parser.add_argument("--track", choices=["network_only", "multimodal", "host_kernel", "power_only"], default="network_only")
    parser.add_argument("--output-dir", default="results/smdevc_native")
    parser.add_argument("--decision-field", choices=["confirmed_attack", "raw_abnormal"], default="confirmed_attack")
    parser.add_argument("--enabled-rules", default="")
    parser.add_argument("--allowed-dst-ports")
    parser.add_argument("--new-dst-port-threshold", type=float)
    parser.add_argument("--new-service-threshold", type=float)
    parser.add_argument("--connection-rate-threshold", type=float)
    parser.add_argument("--packet-rate-threshold", type=float)
    parser.add_argument("--flow-rate-threshold", type=float)
    parser.add_argument("--request-rate-threshold", type=float)
    parser.add_argument("--active-session-threshold", type=float)
    parser.add_argument("--resource-deviation-threshold", type=float)
    parser.add_argument("--power-deviation-threshold", type=float)
    parser.add_argument("--cpu-usage-threshold", type=float)
    parser.add_argument("--memory-usage-threshold", type=float)
    parser.add_argument("--hpc-instruction-threshold", type=float)
    parser.add_argument("--hpc-cache-miss-threshold", type=float)
    parser.add_argument("--min-compliance-windows", type=int)
    parser.add_argument("--compliance-threshold", type=float)
    parser.add_argument("--recovery-threshold", type=float)
    parser.add_argument("--consecutive-abnormal-threshold", type=int)
    args = parser.parse_args()

    pd = __import__("pandas")
    prepared_dir = Path(args.prepared_dir)
    test_dir = prepared_dir / "smdevc" / args.track
    test_path = test_dir / "test.csv"
    labels_path = test_dir / "test_labels.csv"
    if not test_path.exists():
        raise SystemExit(f"Missing SMDEVC test data: {test_path}")
    if not labels_path.exists():
        raise SystemExit(f"Missing SMDEVC test labels for metric calculation: {labels_path}")

    test = pd.read_csv(test_path)
    sort_cols = [column for column in ["scenario_run_id", "timestamp", "sample_id"] if column in test.columns]
    if sort_cols:
        test = test.sort_values(sort_cols, na_position="last")
    labels = pd.read_csv(labels_path)
    label_map = dict(zip(labels["sample_id"].astype(str), labels["binary_label"].astype(int)))
    role_map = (
        dict(zip(labels["sample_id"].astype(str), labels["window_role"].astype(str)))
        if "window_role" in labels.columns
        else {}
    )

    detector = NativeSMDEVCDetector(_build_config(args))
    rows = []
    y_true = []
    y_pred = []
    metric_y_true = []
    metric_y_pred = []
    previous_scenario = None
    start = time.perf_counter()
    for row_dict in test.to_dict(orient="records"):
        scenario = row_dict.get("scenario_run_id")
        if previous_scenario is not None and scenario != previous_scenario:
            detector.reset()
        previous_scenario = scenario
        result = detector.predict_row(row_dict)
        true_value = int(label_map.get(str(row_dict.get("sample_id", "")), 0))
        out = result.to_row(y_true=true_value)
        out["sample_id"] = row_dict.get("sample_id", "")
        out["station_id"] = row_dict.get("station_id", "UNKNOWN")
        out["scenario_run_id"] = row_dict.get("scenario_run_id", "")
        out["y_pred"] = int(getattr(result, args.decision_field))
        out["decision_field"] = args.decision_field
        rows.append(out)
        y_true.append(true_value)
        y_pred.append(int(out["y_pred"]))
        if role_map.get(str(row_dict.get("sample_id", "")), "evaluate") == "evaluate":
            metric_y_true.append(true_value)
            metric_y_pred.append(int(out["y_pred"]))

    elapsed = time.perf_counter() - start
    avg_inference = elapsed / max(1, len(rows))
    metrics = binary_metrics(metric_y_true or y_true, metric_y_pred or y_pred)
    metrics["avg_inference_time_sec"] = avg_inference
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(rows).to_csv(output_dir / "smdevc_native_predictions.csv", index=False)
    write_metric_outputs({"smdevc_native": metrics}, output_dir)
    pd.DataFrame(
        [{"method": "smdevc_native", "avg_inference_time_sec": avg_inference, "training_time_sec": 0.0}]
    ).to_csv(output_dir / "runtime_summary.csv", index=False)
    print({"method": "smdevc_native", "samples": len(rows), "metrics": metrics})


if __name__ == "__main__":
    main()
