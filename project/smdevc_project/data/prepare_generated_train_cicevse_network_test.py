from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .prepare_cicevse2024 import _canonical_network_file
from .prepare_seeded_own import _ordered_columns, _write_cnn_lstm, _write_smdevc_sets, _write_tabular_splits
from .schema_discovery import DiscoveryOverrides, discover_files, require_pandas, run_schema_discovery
from .splitting import assert_no_group_leakage
from .windowing import window_network_frame


def _default_network_overrides(overrides: DiscoveryOverrides | None = None) -> DiscoveryOverrides:
    if overrides is None:
        overrides = DiscoveryOverrides()
    if overrides.network_timestamp_col is None:
        overrides.network_timestamp_col = "bidirectional_first_seen_ms"
    if overrides.network_src_port_col is None:
        overrides.network_src_port_col = "src_port"
    if overrides.network_dst_port_col is None:
        overrides.network_dst_port_col = "dst_port"
    if overrides.network_protocol_col is None:
        overrides.network_protocol_col = "protocol"
    if overrides.network_service_col is None:
        overrides.network_service_col = "application_name"
    return overrides


def _fine_label_from_path(path: Path) -> str:
    stem = path.stem.lower()
    for prefix in [
        "evse-a-charging-",
        "evse-a-idle-",
        "evse-b-charging-",
        "evse-b-idle-",
        "evse-b-maliciousev-",
    ]:
        if stem.startswith(prefix):
            return stem[len(prefix) :]
    return stem


def _coarse_label(path: Path) -> tuple[int, str, str]:
    fine = _fine_label_from_path(path)
    text = path.name.lower()
    if "benign" in text or fine == "benign":
        value = 0
    else:
        # CICEVSE2024 network files encode each attack scenario in the file
        # name. Generic inference misses names such as service-detection and
        # syn-stealth, so treat non-benign network scenarios as attacks.
        value = 1
    return value, "Attack" if value else "Benign", fine


def _scenario_mode(path: Path) -> str:
    text = path.name.lower()
    if "charging" in text:
        return "charging"
    if "idle" in text:
        return "idle"
    if "maliciousev" in text:
        return "malicious_ev"
    return "unknown"


def _read_generated_split(source_prepared_dir: Path, split: str) -> Any:
    pd = require_pandas()
    path = source_prepared_dir / "random_forest" / "network_only" / f"{split}.csv"
    if not path.exists():
        raise SystemExit(f"Missing generated {split} split: {path}")
    frame = pd.read_csv(path, low_memory=False)
    frame["split"] = split
    return frame


def _read_generated_cnn_split(source_prepared_dir: Path, split: str, fallback: Any) -> Any:
    pd = require_pandas()
    canonical_name = "coverage_train_raw_windows.csv" if split == "train" else "coverage_val_raw_windows.csv"
    path = source_prepared_dir / "canonical" / canonical_name
    if not path.exists():
        return fallback.copy()
    frame = pd.read_csv(path, low_memory=False)
    frame = frame[frame.get("window_role", "evaluate") == "evaluate"].copy()
    frame["split"] = split
    return frame


def _prepare_cicevse_network_test(
    origin: Path,
    output_dir: Path,
    roles: dict[str, Any],
    network_files: list[Path],
    window_size_sec: float,
    strict: bool,
) -> tuple[Any, list[dict[str, Any]], list[str]]:
    pd = require_pandas()
    warnings: list[str] = []
    parts = []
    reports = []
    canonical_dir = output_dir / "canonical" / "cicevse_network_file_windows"
    canonical_dir.mkdir(parents=True, exist_ok=True)
    for path in network_files:
        try:
            rows = _canonical_network_file(path, origin, roles)
            windows = window_network_frame(rows, window_size_sec=window_size_sec)
            binary, coarse, fine = _coarse_label(path)
            windows["binary_label"] = binary
            windows["label_coarse"] = coarse
            windows["label_fine"] = fine
            windows["label_source"] = "cicevse2024_filename"
            windows["window_role"] = "evaluate"
            windows["source_file"] = str(path)
            windows["source_relative_path"] = str(path.relative_to(origin))
            windows["split"] = "test"
            windows["scenario_mode"] = _scenario_mode(path)
            windows["run_dir"] = ""
            windows["pcap_path"] = ""
            windows["pattern_key"] = ("attack:" if binary else "normal:") + fine
            windows.to_csv(canonical_dir / f"{path.stem}_windows.csv", index=False)
            parts.append(windows)
            reports.append(
                {
                    "source_file": str(path),
                    "source_rows": int(len(rows)),
                    "window_rows": int(len(windows)),
                    "binary_label": int(binary),
                    "label_fine": fine,
                }
            )
        except Exception as exc:
            message = f"Failed to prepare CICEVSE network test file {path}: {exc}"
            if strict:
                raise
            warnings.append(message)
    if not parts:
        raise SystemExit("No CICEVSE2024 network test files could be prepared.")
    test = pd.concat(parts, ignore_index=True, sort=False)
    return test, reports, warnings


def _write_split_manifest(train: Any, val: Any, test: Any, output_dir: Path) -> Any:
    pd = require_pandas()
    rows = []
    for split, frame in [("train", train), ("val", val), ("test", test)]:
        if frame.empty:
            continue
        for scenario, group in frame.groupby("scenario_run_id", sort=False):
            start = None
            if "timestamp" in group.columns and group["timestamp"].notna().any():
                start = float(pd.to_numeric(group["timestamp"], errors="coerce").min())
            row = {
                "group_id": scenario,
                "split": split,
                "group_start": start,
                "group_size": int(len(group)),
            }
            for optional in ["seed", "scenario_mode", "label_fine", "source_file"]:
                if optional in group.columns:
                    value = group[optional].dropna().iloc[0] if group[optional].notna().any() else ""
                    row[optional] = value
            rows.append(row)
    manifest = pd.DataFrame(rows)
    manifest.to_csv(output_dir / "splits" / "split_manifest.csv", index=False)
    assert_no_group_leakage([{"scenario_run_id": row["group_id"], "split": row["split"]} for _, row in manifest.iterrows()])
    return manifest


def prepare_generated_train_cicevse_network_test(
    generated_prepared_dir: Path,
    origin: Path,
    output_dir: Path,
    overrides: DiscoveryOverrides | None = None,
    strict: bool = False,
    window_size_sec: float = 1.0,
    sequence_length: int = 10,
) -> dict[str, Any]:
    pd = require_pandas()
    output_dir.mkdir(parents=True, exist_ok=True)
    for name in [
        "schema_discovery",
        "canonical",
        "splits",
        "smdevc",
        "random_forest",
        "xgboost",
        "cnn_lstm",
        "adaptive_random_forest",
        "online_ml",
    ]:
        (output_dir / name).mkdir(parents=True, exist_ok=True)

    overrides = _default_network_overrides(overrides)
    discovery = run_schema_discovery(origin, output_dir, overrides=overrides, strict=strict)
    files_by_modality, file_warnings = discover_files(origin)
    network_files = files_by_modality["network"]
    if not network_files:
        raise SystemExit("No CICEVSE2024 network CSV files found.")

    train = _read_generated_split(generated_prepared_dir, "train")
    val = _read_generated_split(generated_prepared_dir, "val")
    cnn_train = _read_generated_cnn_split(generated_prepared_dir, "train", train)
    cnn_val = _read_generated_cnn_split(generated_prepared_dir, "val", val)

    test, test_reports, prep_warnings = _prepare_cicevse_network_test(
        origin=origin,
        output_dir=output_dir,
        roles=discovery.inferred_roles,
        network_files=network_files,
        window_size_sec=window_size_sec,
        strict=strict,
    )

    all_columns = _ordered_columns([train, val, test])
    train = train.reindex(columns=all_columns)
    val = val.reindex(columns=all_columns)
    test = test.reindex(columns=all_columns)
    train.to_csv(output_dir / "canonical" / "generated_train_windows.csv", index=False)
    val.to_csv(output_dir / "canonical" / "generated_val_windows.csv", index=False)
    test.to_csv(output_dir / "canonical" / "cicevse_network_test_windows.csv", index=False)

    _write_split_manifest(train, val, test, output_dir)
    _write_tabular_splits(train, val, test, output_dir)
    _write_smdevc_sets(pd.concat([train, val], ignore_index=True, sort=False), test, output_dir)
    _write_cnn_lstm(cnn_train, cnn_val, test, output_dir, sequence_length)

    warnings = list(discovery.warnings) + list(file_warnings) + prep_warnings
    report = {
        "mode": "generated_train_cicevse_network_test",
        "generated_prepared_dir": str(generated_prepared_dir),
        "origin": str(origin),
        "network_test_files": len(network_files),
        "window_size_sec": window_size_sec,
        "sequence_length": sequence_length,
        "rows": {"train": int(len(train)), "val": int(len(val)), "test": int(len(test))},
        "cnn_rows": {"train": int(len(cnn_train)), "val": int(len(cnn_val)), "test": int(len(test))},
        "test_label_counts": {str(k): int(v) for k, v in test["binary_label"].value_counts().to_dict().items()},
        "test_label_fine_counts": {str(k): int(v) for k, v in test["label_fine"].value_counts().sort_index().to_dict().items()},
        "cicevse_test_preparation": test_reports,
        "warnings": warnings,
    }
    (output_dir / "processing_report.json").write_text(json.dumps(report, ensure_ascii=True, indent=2) + "\n")
    (output_dir / "warnings.log").write_text("\n".join(warnings) + ("\n" if warnings else ""))
    return report
