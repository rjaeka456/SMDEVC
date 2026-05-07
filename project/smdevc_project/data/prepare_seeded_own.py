from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .pcap_windows import SeedRun, find_seed_runs, packets_to_seed_windows, tshark_pcap_to_packets
from .prepare_seeded_external import METADATA_COLUMNS, _traffic_numeric_columns
from .schema_discovery import require_pandas
from .splitting import assert_no_group_leakage


DEFAULT_TRAIN_SEEDS = [1, 2, 3, 4]
DEFAULT_VAL_SEEDS = [5]
DEFAULT_TEST_SEEDS = [6, 7, 8, 9, 10]


def _read_json(path: Path) -> dict[str, Any]:
    try:
        return json.loads(path.read_text())
    except Exception:
        return {}


def _seed_metadata(seed_run: SeedRun) -> dict[str, Any]:
    metadata = _read_json(seed_run.run_dir / "run_metadata.json")
    plan = _read_json(seed_run.run_dir / "shared" / "attack_plan.json")
    scenario_type = str(metadata.get("scenario_type") or plan.get("scenario_type") or "")
    scenario_mode = str(plan.get("scenario_mode") or scenario_type.replace("attack_", "") or "")
    return {
        "seed": seed_run.seed,
        "scenario_type": scenario_type,
        "scenario_mode": scenario_mode,
        "run_dir": str(seed_run.run_dir),
        "pcap_path": str(seed_run.pcap_path),
    }


def _convert_seed_windows(
    runs_dir: Path,
    seeds: list[int],
    split: str,
    pcap_csv_dir: Path,
    window_size_sec: float,
    include_empty_pcap_windows: bool,
) -> tuple[Any, list[dict[str, Any]]]:
    pd = require_pandas()
    parts = []
    reports: list[dict[str, Any]] = []
    for seed_run in find_seed_runs(runs_dir, seeds, require_validation_pass=True):
        packets = tshark_pcap_to_packets(seed_run.pcap_path)
        packet_csv = pcap_csv_dir / f"{seed_run.scenario_id}_packets.csv"
        packets.to_csv(packet_csv, index=False)
        windows = packets_to_seed_windows(
            packets,
            seed_run,
            window_size_sec=window_size_sec,
            include_empty_windows=include_empty_pcap_windows,
        )
        metadata = _seed_metadata(seed_run)
        for key, value in metadata.items():
            windows[key] = value
        windows["split"] = split
        windows.to_csv(pcap_csv_dir / f"{seed_run.scenario_id}_windows.csv", index=False)
        parts.append(windows)
        reports.append(
            {
                **metadata,
                "packet_rows": int(len(packets)),
                "window_rows": int(len(windows)),
                "attack_windows": int(windows["binary_label"].sum()) if "binary_label" in windows.columns else 0,
            }
        )
    if not parts:
        return pd.DataFrame(), reports
    return pd.concat(parts, ignore_index=True, sort=False), reports


def _ordered_columns(frames: list[Any]) -> list[str]:
    columns: list[str] = []
    for frame in frames:
        for column in frame.columns:
            if column not in columns:
                columns.append(column)
    return columns


def _write_tabular_splits(train: Any, val: Any, test: Any, output_dir: Path) -> None:
    pd = require_pandas()
    all_columns = _ordered_columns([train, val, test])
    train = train.reindex(columns=all_columns)
    val = val.reindex(columns=all_columns)
    test = test.reindex(columns=all_columns)
    for split, frame in [("train", train), ("val", val), ("test", test)]:
        frame.to_csv(output_dir / "splits" / f"network_only_{split}.csv", index=False)
        for model_dir in ["random_forest", "xgboost", "adaptive_random_forest"]:
            target = output_dir / model_dir / "network_only"
            target.mkdir(parents=True, exist_ok=True)
            frame.to_csv(target / f"{split}.csv", index=False)
    summary_rows = []
    for split, frame in [("train", train), ("val", val), ("test", test)]:
        groups = int(frame["scenario_run_id"].nunique()) if not frame.empty else 0
        summary_rows.append({"split": split, "rows": int(len(frame)), "groups": groups})
    pd.DataFrame(summary_rows).to_csv(output_dir / "splits" / "split_summary.csv", index=False)


def _write_smdevc_sets(tune: Any, test: Any, output_dir: Path) -> None:
    smdevc_dir = output_dir / "smdevc" / "network_only"
    smdevc_dir.mkdir(parents=True, exist_ok=True)

    def write_set(name: str, frame: Any) -> None:
        label_cols = [
            column
            for column in ["sample_id", "scenario_run_id", "seed", "binary_label", "label_coarse", "label_fine"]
            if column in frame.columns
        ]
        if "window_role" in frame.columns and "window_role" not in label_cols:
            label_cols.append("window_role")
        metadata_cols = [
            column
            for column in [
                "sample_id",
                "station_id",
                "scenario_run_id",
                "seed",
                "scenario_type",
                "scenario_mode",
                "window_role",
                "source_file",
                "source_relative_path",
                "run_dir",
            ]
            if column in frame.columns
        ]
        frame.drop(columns=["binary_label", "label_coarse", "label_fine"], errors="ignore").to_csv(
            smdevc_dir / f"{name}.csv", index=False
        )
        frame[label_cols].to_csv(smdevc_dir / f"{name}_labels.csv", index=False)
        frame[metadata_cols].to_csv(smdevc_dir / f"{name}_metadata.csv", index=False)

    write_set("tune", tune)
    write_set("test", test)


def _numeric_frame(frame: Any, numeric_cols: list[str]) -> Any:
    pd = require_pandas()
    np = __import__("numpy")
    out = frame.reindex(columns=numeric_cols)
    out = out.apply(lambda series: pd.to_numeric(series, errors="coerce")).fillna(0.0)
    heavy_tail_tokens = (
        "count",
        "rate",
        "bytes",
        "ports",
        "services",
        "session",
        "syn",
        "ack",
        "rst",
        "fin",
    )
    for column in out.columns:
        name = str(column).lower()
        if any(token in name for token in heavy_tail_tokens):
            values = out[column].astype(float)
            out[column] = np.sign(values) * np.log1p(np.abs(values))
    return out


def _standardize_for_cnn(train: Any, val: Any, test: Any, numeric_cols: list[str]) -> tuple[Any, Any, Any, dict[str, Any]]:
    train_num = _numeric_frame(train, numeric_cols)
    val_num = _numeric_frame(val, numeric_cols)
    test_num = _numeric_frame(test, numeric_cols)
    means = train_num.mean(axis=0)
    stds = train_num.std(axis=0).replace(0, 1.0).fillna(1.0)
    return (
        (train_num - means) / stds,
        (val_num - means) / stds,
        (test_num - means) / stds,
        {"mean": means.to_dict(), "std": stds.to_dict()},
    )


def _sequence_export_per_window(frame: Any, values: Any, sequence_length: int) -> tuple[Any, Any, list[str]]:
    np = __import__("numpy")
    X_rows = []
    y_rows = []
    ids: list[str] = []
    if frame.empty:
        return np.empty((0, sequence_length, values.shape[1] if hasattr(values, "shape") else 0), dtype=float), np.empty((0,), dtype=int), ids
    sort_cols = [column for column in ["scenario_run_id", "timestamp", "sample_id"] if column in frame.columns]
    ordered = frame.sort_values(sort_cols, na_position="last") if sort_cols else frame
    ordered_values = values.loc[ordered.index].to_numpy(dtype=float)
    labels = ordered["binary_label"].fillna(0).astype(int).to_numpy()
    sample_ids = ordered["sample_id"].astype(str).tolist()
    scenarios = ordered["scenario_run_id"].astype(str).tolist()
    for scenario in dict.fromkeys(scenarios):
        indices = [index for index, value in enumerate(scenarios) if value == scenario]
        scenario_values = ordered_values[indices]
        scenario_labels = labels[indices]
        scenario_ids = [sample_ids[index] for index in indices]
        for local_index, sample_id in enumerate(scenario_ids):
            start = max(0, local_index - sequence_length + 1)
            sequence = scenario_values[start : local_index + 1]
            if len(sequence) < sequence_length:
                pad = np.zeros((sequence_length - len(sequence), scenario_values.shape[1]), dtype=float)
                sequence = np.vstack([pad, sequence])
            X_rows.append(sequence)
            y_rows.append(int(scenario_labels[local_index]))
            ids.append(sample_id)
    return np.asarray(X_rows, dtype=float), np.asarray(y_rows, dtype=int), ids


def _write_cnn_lstm(train: Any, val: Any, test: Any, output_dir: Path, sequence_length: int) -> None:
    np = __import__("numpy")
    pd = require_pandas()
    cnn_dir = output_dir / "cnn_lstm" / "network_only"
    cnn_dir.mkdir(parents=True, exist_ok=True)
    combined = pd.concat([train, val, test], ignore_index=True, sort=False)
    numeric_cols = _traffic_numeric_columns(combined)
    train_values, val_values, test_values, scaler = _standardize_for_cnn(train, val, test, numeric_cols)
    exports = [
        ("train", *_sequence_export_per_window(train, train_values, sequence_length)),
        ("val", *_sequence_export_per_window(val, val_values, sequence_length)),
        ("test", *_sequence_export_per_window(test, test_values, sequence_length)),
    ]
    for split, X, y, ids in exports:
        np.save(cnn_dir / f"X_{split}.npy", X)
        np.save(cnn_dir / f"y_{split}.npy", y)
        source_frame = {"train": train, "val": val, "test": test}[split]
        role_map = (
            dict(zip(source_frame["sample_id"].astype(str), source_frame["window_role"].astype(str)))
            if "sample_id" in source_frame.columns and "window_role" in source_frame.columns
            else {}
        )
        pd.DataFrame(
            {
                "sequence_id": ids,
                "sample_id": ids,
                "window_role": [role_map.get(str(sample_id), "evaluate") for sample_id in ids],
            }
        ).to_csv(cnn_dir / f"{split}_sequence_ids.csv", index=False)
    (cnn_dir / "feature_columns.json").write_text(json.dumps(numeric_cols, ensure_ascii=True, indent=2) + "\n")
    (cnn_dir / "standardization.json").write_text(json.dumps(scaler, ensure_ascii=True, indent=2) + "\n")


def _write_split_manifest(frames_by_split: dict[str, Any], output_dir: Path) -> Any:
    pd = require_pandas()
    rows = []
    for split, frame in frames_by_split.items():
        if frame.empty:
            continue
        for scenario, group in frame.groupby("scenario_run_id"):
            start = None
            if "timestamp" in group.columns and group["timestamp"].notna().any():
                start = float(pd.to_numeric(group["timestamp"], errors="coerce").min())
            rows.append(
                {
                    "group_id": scenario,
                    "split": split,
                    "seed": int(group["seed"].iloc[0]) if "seed" in group.columns else "",
                    "scenario_mode": str(group["scenario_mode"].iloc[0]) if "scenario_mode" in group.columns else "",
                    "group_start": start,
                    "group_size": int(len(group)),
                }
            )
    manifest = pd.DataFrame(rows)
    manifest.to_csv(output_dir / "splits" / "split_manifest.csv", index=False)
    assert_no_group_leakage([{"scenario_run_id": row["group_id"], "split": row["split"]} for _, row in manifest.iterrows()])
    return manifest


def prepare_seeded_own_pipeline(
    runs_dir: Path,
    output_dir: Path,
    train_seeds: list[int] | None = None,
    val_seeds: list[int] | None = None,
    test_seeds: list[int] | None = None,
    window_size_sec: float = 1.0,
    sequence_length: int = 30,
    include_empty_pcap_windows: bool = True,
) -> dict[str, Any]:
    pd = require_pandas()
    train_seeds = train_seeds or DEFAULT_TRAIN_SEEDS
    val_seeds = val_seeds or DEFAULT_VAL_SEEDS
    test_seeds = test_seeds or DEFAULT_TEST_SEEDS
    output_dir.mkdir(parents=True, exist_ok=True)
    for name in [
        "canonical",
        "pcap_csv",
        "splits",
        "smdevc",
        "random_forest",
        "xgboost",
        "cnn_lstm",
        "adaptive_random_forest",
        "online_ml",
    ]:
        (output_dir / name).mkdir(parents=True, exist_ok=True)

    pcap_csv_dir = output_dir / "pcap_csv"
    train, train_reports = _convert_seed_windows(
        runs_dir, train_seeds, "train", pcap_csv_dir, window_size_sec, include_empty_pcap_windows
    )
    val, val_reports = _convert_seed_windows(
        runs_dir, val_seeds, "val", pcap_csv_dir, window_size_sec, include_empty_pcap_windows
    )
    test, test_reports = _convert_seed_windows(
        runs_dir, test_seeds, "test", pcap_csv_dir, window_size_sec, include_empty_pcap_windows
    )
    if train.empty or test.empty:
        raise SystemExit("Seeded pipeline requires non-empty train and test seed windows.")

    all_columns = _ordered_columns([train, val, test])
    train = train.reindex(columns=all_columns)
    val = val.reindex(columns=all_columns)
    test = test.reindex(columns=all_columns)
    tune = pd.concat([train, val], ignore_index=True, sort=False)

    train.to_csv(output_dir / "canonical" / "seeded_train_windows.csv", index=False)
    val.to_csv(output_dir / "canonical" / "seeded_val_windows.csv", index=False)
    tune.to_csv(output_dir / "canonical" / "seeded_tune_windows.csv", index=False)
    test.to_csv(output_dir / "canonical" / "seeded_test_windows.csv", index=False)

    _write_split_manifest({"train": train, "val": val, "test": test}, output_dir)
    _write_tabular_splits(train, val, test, output_dir)
    _write_smdevc_sets(tune, test, output_dir)
    _write_cnn_lstm(train, val, test, output_dir, sequence_length)

    reports = {"train": train_reports, "val": val_reports, "test": test_reports}
    label_counts = {
        split: {str(k): int(v) for k, v in frame["binary_label"].value_counts().to_dict().items()}
        for split, frame in [("train", train), ("val", val), ("test", test)]
    }
    report = {
        "mode": "seeded_own_train_val_test",
        "runs_dir": str(runs_dir),
        "train_seeds": train_seeds,
        "val_seeds": val_seeds,
        "test_seeds": test_seeds,
        "window_size_sec": window_size_sec,
        "sequence_length": sequence_length,
        "rows": {"train": int(len(train)), "val": int(len(val)), "tune": int(len(tune)), "test": int(len(test))},
        "label_counts": label_counts,
        "pcap_conversion": reports,
        "dropped_for_baseline_metadata": sorted(METADATA_COLUMNS | {"seed", "scenario_type", "scenario_mode", "run_dir"}),
    }
    (output_dir / "processing_report.json").write_text(json.dumps(report, ensure_ascii=True, indent=2) + "\n")
    (output_dir / "warnings.log").write_text("")
    return report
