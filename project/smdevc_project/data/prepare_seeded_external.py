from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from smdevc_project.baselines.features import baseline_feature_frame

from .pcap_windows import find_seed_runs, packets_to_seed_windows, tshark_pcap_to_packets
from .prepare_cicevse2024 import _canonical_network_file
from .schema_discovery import DiscoveryOverrides, discover_files, require_pandas, run_schema_discovery
from .splitting import assert_no_group_leakage
from .windowing import window_network_frame


METADATA_COLUMNS = {
    "binary_label",
    "label_coarse",
    "label_fine",
    "split",
    "sample_id",
    "source_file",
    "source_relative_path",
    "scenario_run_id",
    "station_id",
    "modality",
    "event_type",
    "label_source",
    "window_role",
    "timestamp",
    "window_index",
    "seed",
    "scenario_type",
    "scenario_mode",
    "run_dir",
    "pcap_path",
    "pattern_key",
}


def _empty_like(df: Any) -> Any:
    pd = require_pandas()
    return pd.DataFrame(columns=df.columns)


def _traffic_numeric_columns(df: Any) -> list[str]:
    feature_df = baseline_feature_frame(df)
    return feature_df.select_dtypes(include=["number", "bool"]).columns.tolist()


def _write_baseline_tables(train: Any, test: Any, output_dir: Path) -> None:
    pd = require_pandas()
    all_columns = list(dict.fromkeys(list(train.columns) + list(test.columns)))
    train = train.reindex(columns=all_columns)
    test = test.reindex(columns=all_columns)
    val = _empty_like(train)
    for split, frame in [("train", train), ("val", val), ("test", test)]:
        frame.to_csv(output_dir / "splits" / f"network_only_{split}.csv", index=False)
        for model_dir in ["random_forest", "xgboost"]:
            target = output_dir / model_dir / "network_only"
            target.mkdir(parents=True, exist_ok=True)
            frame.to_csv(target / f"{split}.csv", index=False)
    split_summary = pd.DataFrame(
        [
            {"split": "train", "rows": int(len(train)), "groups": int(train["scenario_run_id"].nunique())},
            {"split": "val", "rows": 0, "groups": 0},
            {"split": "test", "rows": int(len(test)), "groups": int(test["scenario_run_id"].nunique())},
        ]
    )
    split_summary.to_csv(output_dir / "splits" / "split_summary.csv", index=False)


def _write_smdevc_test(test: Any, output_dir: Path) -> None:
    smdevc_dir = output_dir / "smdevc" / "network_only"
    smdevc_dir.mkdir(parents=True, exist_ok=True)
    label_cols = [column for column in ["sample_id", "scenario_run_id", "binary_label", "label_coarse", "label_fine"] if column in test.columns]
    metadata_cols = [
        column
        for column in ["sample_id", "station_id", "scenario_run_id", "source_file", "source_relative_path"]
        if column in test.columns
    ]
    test.drop(columns=["binary_label", "label_coarse", "label_fine"], errors="ignore").to_csv(smdevc_dir / "test.csv", index=False)
    test[label_cols].to_csv(smdevc_dir / "test_labels.csv", index=False)
    test[metadata_cols].to_csv(smdevc_dir / "test_metadata.csv", index=False)


def _sequence_export(frame: Any, numeric_cols: list[str], sequence_length: int, sequence_stride: int) -> tuple[Any, Any, list[str]]:
    np = __import__("numpy")
    X_rows = []
    y_rows = []
    ids = []
    if frame.empty:
        return np.empty((0, sequence_length, len(numeric_cols)), dtype=float), np.empty((0,), dtype=int), ids
    sort_cols = [column for column in ["scenario_run_id", "timestamp", "sample_id"] if column in frame.columns]
    frame = frame.sort_values(sort_cols, na_position="last") if sort_cols else frame
    for scenario, group in frame.groupby("scenario_run_id", sort=False):
        values = group[numeric_cols].apply(lambda series: __import__("pandas").to_numeric(series, errors="coerce")).fillna(0).to_numpy(dtype=float)
        labels = group["binary_label"].fillna(0).to_numpy(dtype=int)
        if len(values) < sequence_length:
            continue
        for start in range(0, len(values) - sequence_length + 1, sequence_stride):
            end = start + sequence_length
            X_rows.append(values[start:end])
            y_rows.append(int(labels[start:end].max()))
            ids.append(f"{scenario}:seq{start:04d}")
    return np.asarray(X_rows, dtype=float), np.asarray(y_rows, dtype=int), ids


def _write_cnn_lstm(train: Any, test: Any, output_dir: Path, sequence_length: int, sequence_stride: int) -> None:
    np = __import__("numpy")
    pd = require_pandas()
    cnn_dir = output_dir / "cnn_lstm" / "network_only"
    cnn_dir.mkdir(parents=True, exist_ok=True)
    combined = __import__("pandas").concat([train, test], ignore_index=True, sort=False)
    numeric_cols = _traffic_numeric_columns(combined)
    X_train, y_train, train_ids = _sequence_export(train, numeric_cols, sequence_length, sequence_stride)
    X_test, y_test, test_ids = _sequence_export(test, numeric_cols, sequence_length, sequence_stride)
    X_val = np.empty((0, sequence_length, len(numeric_cols)), dtype=float)
    y_val = np.empty((0,), dtype=int)
    for split, X, y, ids in [
        ("train", X_train, y_train, train_ids),
        ("val", X_val, y_val, []),
        ("test", X_test, y_test, test_ids),
    ]:
        np.save(cnn_dir / f"X_{split}.npy", X)
        np.save(cnn_dir / f"y_{split}.npy", y)
        pd.DataFrame({"sequence_id": ids}).to_csv(cnn_dir / f"{split}_sequence_ids.csv", index=False)
    (cnn_dir / "feature_columns.json").write_text(json.dumps(numeric_cols, ensure_ascii=True, indent=2) + "\n")


def _split_manifest(train: Any, test: Any, output_dir: Path) -> Any:
    pd = require_pandas()
    rows = []
    for split, frame in [("train", train), ("test", test)]:
        for scenario, group in frame.groupby("scenario_run_id"):
            start = None
            if "timestamp" in group.columns and group["timestamp"].notna().any():
                start = float(pd.to_numeric(group["timestamp"], errors="coerce").min())
            rows.append({"group_id": scenario, "split": split, "group_start": start, "group_size": int(len(group))})
    manifest = pd.DataFrame(rows)
    manifest.to_csv(output_dir / "splits" / "split_manifest.csv", index=False)
    assert_no_group_leakage([{"scenario_run_id": row["group_id"], "split": row["split"]} for _, row in manifest.iterrows()])
    return manifest


def prepare_cicevse_train_seeded_test(
    origin: Path,
    runs_dir: Path,
    output_dir: Path,
    seeds: list[int] | None = None,
    overrides: DiscoveryOverrides | None = None,
    strict: bool = False,
    window_size_sec: float = 1.0,
    sequence_length: int = 30,
    sequence_stride: int = 1,
    include_empty_pcap_windows: bool = True,
) -> dict[str, Any]:
    pd = require_pandas()
    seeds = seeds or [1, 2, 3]
    output_dir.mkdir(parents=True, exist_ok=True)
    for name in [
        "schema_discovery",
        "canonical",
        "pcap_csv",
        "splits",
        "smdevc",
        "random_forest",
        "xgboost",
        "cnn_lstm",
        "online_ml",
    ]:
        (output_dir / name).mkdir(parents=True, exist_ok=True)
    discovery = run_schema_discovery(origin, output_dir, overrides=overrides, strict=strict)
    files_by_modality, warnings = discover_files(origin)
    all_warnings = list(discovery.warnings) + list(warnings)
    network_files = files_by_modality["network"]
    if not network_files:
        raise SystemExit("No CICEVSE2024 network CSV/Excel files found for baseline training.")

    train_parts = []
    for path in network_files:
        try:
            train_parts.append(_canonical_network_file(path, origin, discovery.inferred_roles))
        except Exception as exc:
            message = f"Failed to canonicalize training file {path}: {exc}"
            if strict:
                raise
            all_warnings.append(message)
    if not train_parts:
        raise SystemExit("No CICEVSE2024 network files could be canonicalized for training.")
    cicevse_rows = pd.concat(train_parts, ignore_index=True)
    cicevse_rows.to_csv(output_dir / "canonical" / "cicevse_network_rows.csv", index=False)
    train_windows = window_network_frame(cicevse_rows, window_size_sec=window_size_sec)
    train_windows["split"] = "train"
    train_windows.to_csv(output_dir / "canonical" / "cicevse_train_windows.csv", index=False)

    seed_runs = find_seed_runs(runs_dir, seeds)
    test_parts = []
    pcap_reports = []
    for seed_run in seed_runs:
        packets = tshark_pcap_to_packets(seed_run.pcap_path)
        packet_csv = output_dir / "pcap_csv" / f"{seed_run.scenario_id}_packets.csv"
        packets.to_csv(packet_csv, index=False)
        windows = packets_to_seed_windows(
            packets,
            seed_run,
            window_size_sec=window_size_sec,
            include_empty_windows=include_empty_pcap_windows,
        )
        windows.to_csv(output_dir / "pcap_csv" / f"{seed_run.scenario_id}_windows.csv", index=False)
        test_parts.append(windows)
        pcap_reports.append(
            {
                "seed": seed_run.seed,
                "scenario_id": seed_run.scenario_id,
                "run_dir": str(seed_run.run_dir),
                "pcap_path": str(seed_run.pcap_path),
                "packet_rows": int(len(packets)),
                "window_rows": int(len(windows)),
                "attack_windows": int(windows["binary_label"].sum()),
            }
        )
    test_windows = pd.concat(test_parts, ignore_index=True)
    test_windows.to_csv(output_dir / "canonical" / "seeded_external_test_windows.csv", index=False)

    _split_manifest(train_windows, test_windows, output_dir)
    _write_baseline_tables(train_windows, test_windows, output_dir)
    _write_smdevc_test(test_windows, output_dir)
    _write_cnn_lstm(train_windows, test_windows, output_dir, sequence_length, sequence_stride)

    report = {
        "mode": "cicevse_train_seeded_pcap_test",
        "origin": str(origin),
        "runs_dir": str(runs_dir),
        "network_train_files": len(network_files),
        "cicevse_train_source_rows": int(len(cicevse_rows)),
        "cicevse_train_window_rows": int(len(train_windows)),
        "seeded_test_window_rows": int(len(test_windows)),
        "seeded_test_groups": int(test_windows["scenario_run_id"].nunique()),
        "seeded_test_label_counts": {str(k): int(v) for k, v in test_windows["binary_label"].value_counts().to_dict().items()},
        "pcap_conversion": pcap_reports,
        "warnings": all_warnings,
    }
    (output_dir / "warnings.log").write_text("\n".join(all_warnings) + ("\n" if all_warnings else ""))
    (output_dir / "processing_report.json").write_text(json.dumps(report, ensure_ascii=True, indent=2) + "\n")
    return report
