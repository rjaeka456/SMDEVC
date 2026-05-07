from __future__ import annotations

import json
from pathlib import Path
import time
from typing import Any

from smdevc_project.evaluation.metrics import binary_metrics
from smdevc_project.smdevc import SMDEVCDetector
from smdevc_project.smdevc.config import ComplianceConfig, RuleThresholds, SMDEVCConfig


# Tune with a margin above the held-out 97% detection target so the selected
# threshold does not sit exactly on a fragile train/validation boundary.
TARGET_RECALL = 0.99


def _config_from_candidate(candidate: dict[str, Any]) -> SMDEVCConfig:
    thresholds = RuleThresholds()
    thresholds.packet_rate_threshold = float(candidate["packet_rate_threshold"])
    thresholds.flow_rate_threshold = float(candidate["flow_rate_threshold"])
    thresholds.new_dst_port_threshold = float(candidate["new_dst_port_threshold"])
    thresholds.new_service_threshold = float(candidate["new_service_threshold"])
    thresholds.connection_rate_threshold = float(candidate["connection_rate_threshold"])
    thresholds.request_rate_threshold = float(candidate["request_rate_threshold"])
    thresholds.active_session_threshold = float(candidate["active_session_threshold"])
    compliance = ComplianceConfig(
        min_compliance_windows=int(candidate["min_compliance_windows"]),
        compliance_threshold=float(candidate["compliance_threshold"]),
        consecutive_abnormal_threshold=int(candidate["consecutive_abnormal_threshold"]),
    )
    return SMDEVCConfig(
        thresholds=thresholds,
        compliance=compliance,
        enabled_rules=set(candidate["enabled_rules"]),
    )


def _predict_frame(frame: Any, labels: Any, config: SMDEVCConfig, decision_field: str) -> tuple[list[int], list[int], float]:
    label_map = dict(zip(labels["sample_id"].astype(str), labels["binary_label"].astype(int)))
    sort_cols = [column for column in ["scenario_run_id", "timestamp", "sample_id"] if column in frame.columns]
    frame = frame.sort_values(sort_cols, na_position="last") if sort_cols else frame
    detector = SMDEVCDetector(config)
    y_true: list[int] = []
    y_pred: list[int] = []
    previous_scenario = None
    start = time.perf_counter()
    for _, row in frame.iterrows():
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


def _candidate_grid() -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    # SMDEVC is a specification-based detector, not a learned rule selector.
    # Keep the configured specification active and tune only thresholds. BR-11
    # is intentionally excluded for the no-trusted-peer track requested by the
    # experiment; rules without corresponding fields return NotApplicable.
    enabled_options = [[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12]]
    for enabled_rules in enabled_options:
        for packet_threshold in [5, 6, 8, 10, 15, 20, 30, 50]:
            for flow_threshold in [1, 2, 5, 10, 20]:
                for new_dst_port_threshold in [0, 1, 2, 3, 5, 7, 10]:
                    for request_rate_threshold in [2, 5, 10, 20, 100]:
                        candidates.append(
                            {
                                "enabled_rules": enabled_rules,
                                "packet_rate_threshold": packet_threshold,
                                "flow_rate_threshold": flow_threshold,
                                "new_dst_port_threshold": new_dst_port_threshold,
                                "new_service_threshold": new_dst_port_threshold,
                                "connection_rate_threshold": 100.0,
                                "request_rate_threshold": request_rate_threshold,
                                "active_session_threshold": 1000.0,
                                "min_compliance_windows": 999,
                                "compliance_threshold": 0.85,
                                "consecutive_abnormal_threshold": 999,
                                "decision_field": "raw_abnormal",
                            }
                        )
    return candidates


def tune_smdevc_config(prepared_dir: Path, track: str, output_dir: Path) -> dict[str, Any]:
    pd = __import__("pandas")
    tune_dir = prepared_dir / "smdevc" / track
    frame_path = tune_dir / "tune.csv"
    labels_path = tune_dir / "tune_labels.csv"
    if not frame_path.exists() or not labels_path.exists():
        raise SystemExit(f"Missing SMDEVC tune data under {tune_dir}")
    frame = pd.read_csv(frame_path)
    labels = pd.read_csv(labels_path)
    rows = []
    best: dict[str, Any] | None = None
    best_metrics: dict[str, object] | None = None
    for candidate in _candidate_grid():
        config = _config_from_candidate(candidate)
        y_true, y_pred, avg_infer = _predict_frame(frame, labels, config, candidate["decision_field"])
        metrics = binary_metrics(y_true, y_pred)
        metrics["avg_inference_time_sec"] = avg_infer
        row = {
            **{key: ("|".join(map(str, value)) if key == "enabled_rules" else value) for key, value in candidate.items()},
            **{key: value for key, value in metrics.items() if key != "confusion_matrix"},
            "confusion_matrix": json.dumps(metrics["confusion_matrix"], sort_keys=True),
        }
        rows.append(row)
        target_met = float(metrics["recall"]) >= TARGET_RECALL
        ranking = (
            int(target_met),
            float(metrics["f1_score"] if target_met else metrics["recall"]),
            float(metrics["balanced_accuracy"]),
            float(metrics["mcc"]),
        )
        if best is None:
            best = candidate
            best_metrics = metrics
            best_ranking = ranking
        elif ranking > best_ranking:  # type: ignore[name-defined]
            best = candidate
            best_metrics = metrics
            best_ranking = ranking
    if best is None or best_metrics is None:
        raise SystemExit("SMDEVC tuning produced no candidates.")
    output_dir.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(rows).sort_values(["f1_score", "balanced_accuracy", "mcc"], ascending=False).to_csv(
        output_dir / "smdevc_tuning_candidates.csv", index=False
    )
    best_payload = {
        **best,
        "enabled_rules": ",".join(map(str, best["enabled_rules"])),
        "metrics": best_metrics,
    }
    (output_dir / "smdevc_tuned_config.json").write_text(json.dumps(best_payload, ensure_ascii=True, indent=2) + "\n")
    return best_payload
