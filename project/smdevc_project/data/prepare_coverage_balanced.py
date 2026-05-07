from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .pcap_windows import SeedRun, packets_to_seed_windows, tshark_pcap_to_packets
from .prepare_seeded_own import (
    _convert_seed_windows,
    _ordered_columns,
    _write_cnn_lstm,
    _write_smdevc_sets,
    _write_split_manifest,
    _write_tabular_splits,
)
from .schema_discovery import require_pandas


ATTACK_TYPES = [
    "tcp-port-scan",
    "service-version-detection",
    "os-fingerprinting",
    "aggressive-scan",
    "syn-stealth-scan",
    "vulnerability-scan",
    "slowloris-scan",
    "udp-flood",
    "icmp-flood",
    "pshack-flood",
    "icmp-fragmentation",
    "tcp-flood",
    "syn-flood",
    "synonymousIP-flood",
]

NORMAL_TYPES = [
    "idle:normal-idle",
    "idle:heartbeat",
    "idle:benign-delay",
    "idle:benign-jitter",
    "charging:normal-charging",
    "charging:normal-meter-values",
    "charging:benign-delay",
    "charging:benign-jitter",
]

DEFAULT_TEST_SEEDS = list(range(1, 11))


def coverage_scenario_ids(split: str, repeat_start: int = 1, repeat_end: int = 1) -> list[str]:
    scenario_ids: list[str] = []
    for repeat in range(repeat_start, repeat_end + 1):
        suffix = "" if repeat == 1 else f"_r{repeat:02d}"
        scenario_ids.extend([f"tc001_cov_{split}{index:02d}{suffix}" for index in range(1, 4)])
    return scenario_ids


DEFAULT_TRAIN_SCENARIOS = coverage_scenario_ids("train")
DEFAULT_VAL_SCENARIOS = coverage_scenario_ids("val")


def _read_json(path: Path) -> dict[str, Any]:
    try:
        return json.loads(path.read_text())
    except Exception:
        return {}


def _validation_passed(run_dir: Path) -> bool:
    report = run_dir / "validation_report.txt"
    return report.exists() and "PASS overall" in report.read_text(errors="ignore")


def _seed_run_from_metadata(metadata_path: Path) -> SeedRun | None:
    metadata = _read_json(metadata_path)
    scenario_id = str(metadata.get("scenario_id", ""))
    if not scenario_id:
        return None
    run_dir = metadata_path.parent
    plan = _read_json(run_dir / "shared" / "attack_plan.json")
    seed = int(plan.get("seed", 0) or 0)
    archived = metadata.get("pcap", {}).get("archived_pcap_file")
    pcap_file = metadata.get("pcap_file")
    pcap_path = Path(archived) if archived else Path(pcap_file or "")
    if not pcap_path.is_absolute():
        pcap_path = run_dir.parent.parent / pcap_path
    if not pcap_path.exists():
        candidate = run_dir / "pcaps" / f"{scenario_id}_evse.pcap"
        if candidate.exists():
            pcap_path = candidate
    return SeedRun(seed=seed, scenario_id=scenario_id, run_dir=run_dir, pcap_path=pcap_path)


def _find_scenario_runs(runs_dir: Path, scenario_ids: list[str]) -> list[SeedRun]:
    selected: dict[str, SeedRun] = {}
    for metadata_path in sorted(runs_dir.glob("*/run_metadata.json")):
        seed_run = _seed_run_from_metadata(metadata_path)
        if seed_run is None or seed_run.scenario_id not in scenario_ids:
            continue
        if not _validation_passed(seed_run.run_dir):
            continue
        selected[seed_run.scenario_id] = seed_run
    missing = [scenario_id for scenario_id in scenario_ids if scenario_id not in selected]
    if missing:
        raise SystemExit(f"Missing validated coverage scenario runs: {missing}")
    return [selected[scenario_id] for scenario_id in scenario_ids]


def _scenario_metadata(seed_run: SeedRun) -> dict[str, Any]:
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


def _convert_scenario_windows(
    runs_dir: Path,
    scenario_ids: list[str],
    split: str,
    pcap_csv_dir: Path,
    window_size_sec: float,
    include_empty_pcap_windows: bool,
) -> tuple[Any, list[dict[str, Any]]]:
    pd = require_pandas()
    parts = []
    reports: list[dict[str, Any]] = []
    for scenario_run in _find_scenario_runs(runs_dir, scenario_ids):
        packets = tshark_pcap_to_packets(scenario_run.pcap_path)
        packets.to_csv(pcap_csv_dir / f"{scenario_run.scenario_id}_packets.csv", index=False)
        windows = packets_to_seed_windows(
            packets,
            scenario_run,
            window_size_sec=window_size_sec,
            include_empty_windows=include_empty_pcap_windows,
        )
        metadata = _scenario_metadata(scenario_run)
        for key, value in metadata.items():
            windows[key] = value
        windows["split"] = split
        windows.to_csv(pcap_csv_dir / f"{scenario_run.scenario_id}_windows.csv", index=False)
        parts.append(windows)
        reports.append(
            {
                **metadata,
                "scenario_id": scenario_run.scenario_id,
                "packet_rows": int(len(packets)),
                "window_rows": int(len(windows)),
                "attack_windows": int(windows["binary_label"].sum()) if "binary_label" in windows.columns else 0,
            }
        )
    if not parts:
        return pd.DataFrame(), reports
    return pd.concat(parts, ignore_index=True, sort=False), reports


def _add_pattern_key(frame: Any) -> Any:
    frame = frame.copy()

    def key(row: Any) -> str:
        if int(row.get("binary_label", 0)) == 1:
            return f"attack:{row.get('label_fine')}"
        if str(row.get("label_coarse")) == "Benign":
            return f"normal:{row.get('scenario_mode')}:{row.get('label_fine')}"
        return f"other:{row.get('label_coarse')}:{row.get('label_fine')}"

    frame["pattern_key"] = frame.apply(key, axis=1)
    return frame


def _balanced_subset(frame: Any, split: str, random_state: int) -> tuple[Any, dict[str, Any]]:
    pd = require_pandas()
    frame = _add_pattern_key(frame)
    usable = frame[
        (frame["window_role"].fillna("evaluate") == "evaluate")
        & (
            frame["pattern_key"].isin([f"attack:{name}" for name in ATTACK_TYPES])
            | frame["pattern_key"].isin([f"normal:{name}" for name in NORMAL_TYPES])
        )
    ].copy()
    counts = usable["pattern_key"].value_counts().to_dict()
    missing_attacks = [name for name in ATTACK_TYPES if counts.get(f"attack:{name}", 0) == 0]
    missing_normals = [name for name in NORMAL_TYPES if counts.get(f"normal:{name}", 0) == 0]
    if missing_attacks or missing_normals:
        raise SystemExit(f"{split} coverage missing attacks={missing_attacks}, normals={missing_normals}")
    min_attack = min(int(counts[f"attack:{name}"]) for name in ATTACK_TYPES)
    min_normal = min(int(counts[f"normal:{name}"]) for name in NORMAL_TYPES)
    unit = max(8, min(min_attack // 4, min_normal // 7))
    if unit < 1:
        raise SystemExit(f"{split} coverage has too few windows to balance: min_attack={min_attack}, min_normal={min_normal}")
    attack_per_type = 4 * unit
    normal_per_type = 7 * unit
    selected_parts = []
    oversampled_patterns: dict[str, dict[str, int]] = {}
    for name in ATTACK_TYPES:
        group = usable[usable["pattern_key"] == f"attack:{name}"]
        replace = len(group) < attack_per_type
        if replace:
            oversampled_patterns[f"attack:{name}"] = {"available": int(len(group)), "selected": int(attack_per_type)}
        selected_parts.append(group.sample(n=attack_per_type, random_state=random_state, replace=replace))
    for name in NORMAL_TYPES:
        group = usable[usable["pattern_key"] == f"normal:{name}"]
        replace = len(group) < normal_per_type
        if replace:
            oversampled_patterns[f"normal:{name}"] = {"available": int(len(group)), "selected": int(normal_per_type)}
        selected_parts.append(group.sample(n=normal_per_type, random_state=random_state, replace=replace))
    balanced = pd.concat(selected_parts, ignore_index=True, sort=False)
    sort_cols = [column for column in ["scenario_run_id", "timestamp", "sample_id"] if column in balanced.columns]
    balanced = balanced.sort_values(sort_cols, na_position="last") if sort_cols else balanced
    balanced["split"] = split
    report = {
        "split": split,
        "raw_rows": int(len(frame)),
        "usable_rows": int(len(usable)),
        "balanced_rows": int(len(balanced)),
        "attack_per_type": int(attack_per_type),
        "normal_per_type": int(normal_per_type),
        "class_counts": {str(k): int(v) for k, v in balanced["binary_label"].value_counts().to_dict().items()},
        "pattern_counts": {str(k): int(v) for k, v in balanced["pattern_key"].value_counts().sort_index().to_dict().items()},
        "oversampled_patterns": oversampled_patterns,
    }
    return balanced, report


def prepare_coverage_balanced_pipeline(
    runs_dir: Path,
    output_dir: Path,
    train_scenarios: list[str] | None = None,
    val_scenarios: list[str] | None = None,
    test_seeds: list[int] | None = None,
    window_size_sec: float = 1.0,
    sequence_length: int = 10,
    include_empty_pcap_windows: bool = True,
) -> dict[str, Any]:
    pd = require_pandas()
    train_scenarios = train_scenarios or DEFAULT_TRAIN_SCENARIOS
    val_scenarios = val_scenarios or DEFAULT_VAL_SCENARIOS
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
    train_raw, train_reports = _convert_scenario_windows(
        runs_dir, train_scenarios, "train_raw", pcap_csv_dir, window_size_sec, include_empty_pcap_windows
    )
    val_raw, val_reports = _convert_scenario_windows(
        runs_dir, val_scenarios, "val_raw", pcap_csv_dir, window_size_sec, include_empty_pcap_windows
    )
    test, test_reports = _convert_seed_windows(
        runs_dir, test_seeds, "test", pcap_csv_dir, window_size_sec, include_empty_pcap_windows
    )
    train, train_balance = _balanced_subset(train_raw, "train", random_state=42)
    val, val_balance = _balanced_subset(val_raw, "val", random_state=43)

    all_columns = _ordered_columns([train, val, test])
    train = train.reindex(columns=all_columns)
    val = val.reindex(columns=all_columns)
    test = test.reindex(columns=all_columns)
    train_raw.to_csv(output_dir / "canonical" / "coverage_train_raw_windows.csv", index=False)
    val_raw.to_csv(output_dir / "canonical" / "coverage_val_raw_windows.csv", index=False)
    train.to_csv(output_dir / "canonical" / "coverage_train_balanced_windows.csv", index=False)
    val.to_csv(output_dir / "canonical" / "coverage_val_balanced_windows.csv", index=False)
    test.to_csv(output_dir / "canonical" / "seeded_test1_10_windows.csv", index=False)

    _write_split_manifest({"train": train, "val": val, "test": test}, output_dir)
    _write_tabular_splits(train, val, test, output_dir)
    smdevc_tune = pd.concat([train, val], ignore_index=True, sort=False)
    _write_smdevc_sets(smdevc_tune, test, output_dir)
    cnn_train = train_raw[train_raw["window_role"].fillna("evaluate").astype(str) == "evaluate"].copy()
    cnn_val = val_raw[val_raw["window_role"].fillna("evaluate").astype(str) == "evaluate"].copy()
    _write_cnn_lstm(cnn_train, cnn_val, test, output_dir, sequence_length)

    report = {
        "mode": "coverage_balanced_train_val_seed1_10_test",
        "runs_dir": str(runs_dir),
        "train_scenarios": train_scenarios,
        "val_scenarios": val_scenarios,
        "test_seeds": test_seeds,
        "window_size_sec": window_size_sec,
        "sequence_length": sequence_length,
        "rows": {
            "train": int(len(train)),
            "val": int(len(val)),
            "smdevc_tune": int(len(smdevc_tune)),
            "cnn_train": int(len(cnn_train)),
            "cnn_val": int(len(cnn_val)),
            "test": int(len(test)),
        },
        "balance": {"train": train_balance, "val": val_balance},
        "coverage_runs": {"train": train_reports, "val": val_reports, "test": test_reports},
        "test_label_counts": {str(k): int(v) for k, v in test["binary_label"].value_counts().to_dict().items()},
    }
    (output_dir / "processing_report.json").write_text(json.dumps(report, ensure_ascii=True, indent=2) + "\n")
    (output_dir / "warnings.log").write_text("")
    return report
