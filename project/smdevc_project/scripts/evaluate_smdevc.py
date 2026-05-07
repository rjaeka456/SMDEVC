from __future__ import annotations

import argparse
from pathlib import Path
import time

from smdevc_project.evaluation.metrics import binary_metrics, write_metric_outputs
from smdevc_project.smdevc.config import ComplianceConfig, RuleThresholds, SMDEVCConfig
from smdevc_project.smdevc import SMDEVCDetector


def _parse_ports(value: str | None) -> set[int] | None:
    if value is None:
        return None
    ports = set()
    for part in value.split(","):
        part = part.strip()
        if part:
            ports.add(int(part))
    return ports


def _build_config(args: argparse.Namespace) -> SMDEVCConfig:
    thresholds = RuleThresholds()
    compliance = ComplianceConfig()
    ports = _parse_ports(args.allowed_dst_ports)
    if ports is not None:
        thresholds.allowed_dst_ports = ports
    for field in [
        "new_dst_port_threshold",
        "new_service_threshold",
        "connection_rate_threshold",
        "packet_rate_threshold",
        "flow_rate_threshold",
        "request_rate_threshold",
        "active_session_threshold",
        "resource_deviation_threshold",
        "power_deviation_threshold",
        "cpu_usage_threshold",
        "memory_usage_threshold",
        "hpc_instruction_threshold",
        "hpc_cache_miss_threshold",
    ]:
        value = getattr(args, field)
        if value is not None:
            setattr(thresholds, field, value)
    if args.min_compliance_windows is not None:
        compliance.min_compliance_windows = args.min_compliance_windows
    if args.compliance_threshold is not None:
        compliance.compliance_threshold = args.compliance_threshold
    if args.recovery_threshold is not None:
        compliance.recovery_threshold = args.recovery_threshold
    if args.consecutive_abnormal_threshold is not None:
        compliance.consecutive_abnormal_threshold = args.consecutive_abnormal_threshold
    enabled_rules = set(range(1, 13))
    if args.enabled_rules:
        enabled_rules = {int(item) for item in args.enabled_rules.split(",") if item.strip()}
    return SMDEVCConfig(
        thresholds=thresholds,
        compliance=compliance,
        enabled_rules=enabled_rules,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate SMDEVC on a prepared test set.")
    parser.add_argument("--prepared-dir", default="dataset_prepared")
    parser.add_argument("--track", choices=["network_only", "multimodal", "host_kernel", "power_only"], default="network_only")
    parser.add_argument("--output-dir", default="results/smdevc_network_only")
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
    test_records = test.to_dict(orient="records")
    labels = pd.read_csv(labels_path)
    label_map = dict(zip(labels["sample_id"].astype(str), labels["binary_label"].astype(int)))
    role_map = (
        dict(zip(labels["sample_id"].astype(str), labels["window_role"].astype(str)))
        if "window_role" in labels.columns
        else {}
    )
    detector = SMDEVCDetector(_build_config(args))
    rows = []
    y_true = []
    y_pred = []
    metric_y_true = []
    metric_y_pred = []
    start = time.perf_counter()
    previous_scenario = None
    for row_dict in test_records:
        scenario = row_dict.get("scenario_run_id")
        if previous_scenario is not None and scenario != previous_scenario:
            detector.reset()
        previous_scenario = scenario
        result = detector.predict_row(row_dict)
        true_value = int(label_map.get(str(row_dict.get("sample_id", "")), 0))
        out = result.to_row(y_true=true_value)
        out["y_pred"] = int(out[args.decision_field])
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
    pd.DataFrame(rows).to_csv(output_dir / "smdevc_predictions.csv", index=False)
    write_metric_outputs({"smdevc": metrics}, output_dir)
    pd.DataFrame([{"method": "smdevc", "avg_inference_time_sec": avg_inference, "training_time_sec": 0.0}]).to_csv(
        output_dir / "runtime_summary.csv", index=False
    )
    print({"method": "smdevc", "samples": len(rows), "metrics": metrics})


if __name__ == "__main__":
    main()
