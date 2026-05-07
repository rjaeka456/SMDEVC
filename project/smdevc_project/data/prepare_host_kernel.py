from __future__ import annotations

import ast
import json
import random
import re
from pathlib import Path
from typing import Any

from smdevc_project.baselines.features import baseline_feature_frame

from .schema_discovery import require_pandas
from .splitting import assert_no_group_leakage


METADATA_COLUMNS = [
    "sample_id",
    "timestamp",
    "station_id",
    "session_id",
    "scenario_run_id",
    "source_file",
    "source_relative_path",
    "modality",
    "event_type",
    "host_state",
    "attack_name",
    "scenario_name",
    "scenario_family",
    "interface",
    "label_source",
    "split",
    "window_role",
]


def _read_kernel_columns(origin: Path) -> list[str]:
    readme = origin / "Host Events" / "Readme.txt"
    text = readme.read_text(errors="ignore")
    match = re.search(r"X_kernel\s*=\s*(\[.*?\])", text, re.S)
    if not match:
        raise ValueError(f"Could not find X_kernel list in {readme}")
    return [str(item) for item in ast.literal_eval(match.group(1))]


def _clean_text(value: Any) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    if text.lower() in {"nan", "none", "null"}:
        return ""
    return text


def _normalize_token(value: Any) -> str:
    return _clean_text(value).lower().replace(" ", "_")


def _label_row(row: Any) -> int | None:
    label = _normalize_token(row.get("Label"))
    shifted_label = _normalize_token(row.get("Unnamed: 913"))
    if label not in {"attack", "benign"} and shifted_label in {"attack", "benign"}:
        label = shifted_label
    attack = _normalize_token(row.get("Attack"))
    shifted_attack = _normalize_token(row.get("Unnamed: 911"))
    if attack in {"", "0", "none"} and shifted_attack:
        attack = shifted_attack
    if label == "attack":
        return 1
    if label in {"benign", "0"} and attack in {"", "none", "0"}:
        return 0
    if label in {"", "nan"}:
        return None
    if attack not in {"", "none", "0"} and not attack.startswith("writeback"):
        return 1
    return None


def _meaningful(value: Any, allow_none: bool = False) -> str:
    text = _clean_text(value)
    if text == "0":
        return ""
    if not allow_none and text.lower() == "none":
        return ""
    return text


def _first_meaningful(row: Any, columns: list[str], default: str = "", allow_none: bool = False) -> str:
    for column in columns:
        value = _meaningful(row.get(column), allow_none=allow_none)
        if value:
            return value
    return default


def _scenario_family(attack: str, scenario: str, label: int) -> str:
    if label == 0:
        return "benign"
    scenario_norm = _normalize_token(scenario)
    attack_norm = _normalize_token(attack)
    if scenario_norm in {"recon", "dos", "cryptojacking", "backdoor"}:
        return scenario_norm
    if "crypto" in attack_norm:
        return "cryptojacking"
    if "backdoor" in attack_norm:
        return "backdoor"
    if any(token in attack_norm for token in ["flood", "slowloris"]):
        return "dos"
    return "recon"


def _numeric_frame(frame: Any, columns: list[str]) -> Any:
    pd = require_pandas()
    out = frame.reindex(columns=columns)
    return out.apply(lambda series: pd.to_numeric(series, errors="coerce")).fillna(0.0)


def _fit_robust_profile(train_benign: Any, columns: list[str]) -> dict[str, dict[str, float]]:
    pd = require_pandas()
    numeric = _numeric_frame(train_benign, columns)
    median = numeric.median(axis=0)
    mad = (numeric - median).abs().median(axis=0) * 1.4826
    iqr = (numeric.quantile(0.75) - numeric.quantile(0.25)) / 1.349
    std = numeric.std(axis=0)
    scale = mad.mask(mad <= 0)
    scale = scale.fillna(iqr.mask(iqr <= 0))
    scale = scale.fillna(std.mask(std <= 0))
    scale = scale.fillna(1.0)
    return {
        "median": {str(k): float(v) for k, v in median.to_dict().items()},
        "scale": {str(k): float(v) if float(v) > 0 else 1.0 for k, v in scale.to_dict().items()},
    }


def _robust_z(frame: Any, columns: list[str], profile: dict[str, dict[str, float]]) -> Any:
    pd = require_pandas()
    numeric = _numeric_frame(frame, columns)
    median = pd.Series(profile["median"]).reindex(columns).fillna(0.0)
    scale = pd.Series(profile["scale"]).reindex(columns).replace(0, 1.0).fillna(1.0)
    return (numeric - median).abs() / scale


def _top_mean_score(z_frame: Any, columns: list[str], top_n: int = 20) -> Any:
    pd = require_pandas()
    np = __import__("numpy")
    if not columns:
        return pd.Series(0.0, index=z_frame.index)
    values = z_frame.reindex(columns=columns).fillna(0.0).to_numpy(dtype=float)
    if values.size == 0:
        return pd.Series(0.0, index=z_frame.index)
    count = max(1, min(top_n, values.shape[1]))
    selected = np.partition(values, values.shape[1] - count, axis=1)[:, -count:]
    return pd.Series(selected.mean(axis=1), index=z_frame.index)


def _columns_containing(columns: list[str], tokens: tuple[str, ...]) -> list[str]:
    return [column for column in columns if any(token in column.lower() for token in tokens)]


def _add_kernel_scores(frame: Any, kernel_columns: list[str], profile: dict[str, dict[str, float]]) -> Any:
    out = frame.copy()
    z = _robust_z(out, kernel_columns, profile)
    subsets = {
        "file": _columns_containing(
            kernel_columns,
            (
                "filemap",
                "writeback",
                "block_",
                "jbd2_",
                "open",
                "close",
                "read",
                "write",
                "rename",
                "unlink",
                "truncate",
                "fsync",
                "stat",
            ),
        ),
        "permission": _columns_containing(
            kernel_columns,
            ("chmod", "chown", "setxattr", "removexattr", "setuid", "setgid", "capset", "delete_module"),
        ),
        "crypto": _columns_containing(kernel_columns, ("crypto",)),
        "compute": _columns_containing(
            kernel_columns,
            ("cpu_cycles", "raw_syscalls", "sched_sched_stat_runtime", "sched_sched_switch", "task_task"),
        ),
        "memory": _columns_containing(kernel_columns, ("kmem_", "pagemap_", "memory_error", "major-faults")),
        "network": _columns_containing(kernel_columns, ("net_", "tcp_", "udp_", "sock_", "qdisc_", "skb_")),
    }
    out["kernel_global_deviation_score"] = _top_mean_score(z, kernel_columns, top_n=20)
    for name, columns in subsets.items():
        out[f"kernel_{name}_deviation_score"] = _top_mean_score(z, columns, top_n=10)
    out["resource_deviation_score"] = out["kernel_global_deviation_score"]
    out["host_event_count"] = _numeric_frame(out, kernel_columns).sum(axis=1)
    for source, target in [
        ("syscalls_sys_enter_read", "syscall_read_count"),
        ("syscalls_sys_enter_write", "syscall_write_count"),
        ("syscalls_sys_enter_openat", "syscall_open_count"),
        ("syscalls_sys_enter_close", "syscall_close_count"),
    ]:
        out[target] = out[source] if source in out.columns else 0.0
    return out


def _fit_proxy_thresholds(train: Any) -> dict[str, float]:
    thresholds = {}
    benign = train[train["binary_label"].astype(int) == 0]
    source = benign if not benign.empty else train
    for column in [
        "kernel_file_deviation_score",
        "kernel_permission_deviation_score",
        "kernel_crypto_deviation_score",
        "kernel_compute_deviation_score",
        "kernel_global_deviation_score",
    ]:
        quantile = float(source[column].quantile(0.995)) if column in source.columns and not source.empty else 3.0
        thresholds[column] = max(3.0, quantile)
    return thresholds


def _add_rule_proxies(frame: Any, thresholds: dict[str, float]) -> Any:
    out = frame.copy()
    file_score = out["kernel_file_deviation_score"]
    permission_score = out["kernel_permission_deviation_score"]
    crypto_score = out["kernel_crypto_deviation_score"]
    compute_score = out["kernel_compute_deviation_score"]
    global_score = out["kernel_global_deviation_score"]
    out["file_operation_flag"] = file_score > thresholds["kernel_file_deviation_score"]
    out["permission_change_flag"] = permission_score > thresholds["kernel_permission_deviation_score"]
    out["crypto_operation_flag"] = crypto_score > thresholds["kernel_crypto_deviation_score"]
    out["charging_unrelated_crypto"] = out["crypto_operation_flag"]
    out["suspicious_file_activity_proxy"] = (
        out["file_operation_flag"] | out["permission_change_flag"] | out["crypto_operation_flag"]
    )
    out["compute_operation_flag"] = compute_score > thresholds["kernel_compute_deviation_score"]
    out["suspicious_compute_flag"] = out["compute_operation_flag"]
    out["suspicious_host_activity_proxy"] = global_score > thresholds["kernel_global_deviation_score"]
    return out


def _make_block_groups(frame: Any, group_size: int) -> Any:
    pd = require_pandas()
    out = frame.copy()
    base = (
        out["host_state"].astype(str)
        + "|"
        + out["scenario_family"].astype(str)
        + "|"
        + out["attack_name"].astype(str)
        + "|"
        + out["interface"].astype(str)
    )
    out["_base_group"] = base
    block_parts = []
    for _, group in out.groupby("_base_group", sort=False):
        order = group.sort_values(["timestamp", "sample_id"], na_position="last")
        local = pd.Series(range(len(order)), index=order.index)
        block_parts.append((local // max(1, group_size)).astype(int))
    block_index = pd.concat(block_parts).sort_index()
    out["scenario_run_id"] = [
        f"{base_value}|block={int(block):04d}" for base_value, block in zip(out["_base_group"], block_index)
    ]
    out["session_id"] = out["scenario_run_id"]
    return out.drop(columns=["_base_group"])


def _assign_group_splits(frame: Any, val_ratio: float, test_ratio: float, seed: int) -> Any:
    pd = require_pandas()
    rng = random.Random(seed)
    groups = (
        frame.groupby("scenario_run_id", as_index=False)
        .agg(
            binary_label=("binary_label", "max"),
            scenario_family=("scenario_family", "first"),
            host_state=("host_state", "first"),
            group_size=("sample_id", "count"),
            group_start=("timestamp", "min"),
        )
        .sort_values(["scenario_family", "host_state", "scenario_run_id"])
    )
    rows = []
    for _, stratum in groups.groupby(["binary_label", "scenario_family", "host_state"], sort=False):
        ids = stratum["scenario_run_id"].astype(str).tolist()
        rng.shuffle(ids)
        n = len(ids)
        n_test = int(round(n * test_ratio))
        n_val = int(round(n * val_ratio))
        if n >= 3:
            n_test = max(1, n_test)
            n_val = max(1, n_val)
            while n_test + n_val >= n:
                if n_val >= n_test and n_val > 0:
                    n_val -= 1
                elif n_test > 0:
                    n_test -= 1
        elif n == 2:
            n_test = 1
            n_val = 0
        else:
            n_test = 0
            n_val = 0
        assignments = {}
        for group_id in ids[:n_test]:
            assignments[group_id] = "test"
        for group_id in ids[n_test : n_test + n_val]:
            assignments[group_id] = "val"
        for group_id in ids[n_test + n_val :]:
            assignments[group_id] = "train"
        for _, row in stratum.iterrows():
            rows.append(
                {
                    "group_id": row["scenario_run_id"],
                    "split": assignments[str(row["scenario_run_id"])],
                    "binary_label": int(row["binary_label"]),
                    "scenario_family": row["scenario_family"],
                    "host_state": row["host_state"],
                    "group_start": float(row["group_start"]),
                    "group_size": int(row["group_size"]),
                }
            )
    manifest = pd.DataFrame(rows)
    assert_no_group_leakage(
        [{"scenario_run_id": row["group_id"], "split": row["split"]} for _, row in manifest.iterrows()]
    )
    return manifest


def _ordered_columns(frames: list[Any]) -> list[str]:
    columns: list[str] = []
    for frame in frames:
        for column in frame.columns:
            if column not in columns:
                columns.append(column)
    return columns


def _write_smdevc_sets(tune: Any, test: Any, output_dir: Path) -> None:
    smdevc_dir = output_dir / "smdevc" / "host_kernel"
    smdevc_dir.mkdir(parents=True, exist_ok=True)

    def write_set(name: str, frame: Any) -> None:
        label_cols = ["sample_id", "scenario_run_id", "binary_label", "scenario_family", "attack_name", "window_role"]
        metadata_cols = [
            "sample_id",
            "station_id",
            "scenario_run_id",
            "host_state",
            "attack_name",
            "scenario_family",
            "interface",
            "window_role",
            "source_file",
        ]
        frame.drop(columns=["binary_label"], errors="ignore").to_csv(smdevc_dir / f"{name}.csv", index=False)
        frame[label_cols].to_csv(smdevc_dir / f"{name}_labels.csv", index=False)
        frame[metadata_cols].to_csv(smdevc_dir / f"{name}_metadata.csv", index=False)

    write_set("tune", tune)
    write_set("test", test)


def _standardize(train: Any, val: Any, test: Any, columns: list[str]) -> tuple[Any, Any, Any, dict[str, Any]]:
    train_num = _numeric_frame(train, columns)
    val_num = _numeric_frame(val, columns)
    test_num = _numeric_frame(test, columns)
    mean = train_num.mean(axis=0)
    std = train_num.std(axis=0).replace(0, 1.0).fillna(1.0)
    return (
        (train_num - mean) / std,
        (val_num - mean) / std,
        (test_num - mean) / std,
        {"mean": mean.to_dict(), "std": std.to_dict()},
    )


def _sequence_export(frame: Any, values: Any, sequence_length: int) -> tuple[Any, Any, list[str]]:
    np = __import__("numpy")
    X_rows = []
    y_rows = []
    ids = []
    if frame.empty:
        feature_count = values.shape[1] if hasattr(values, "shape") else 0
        return np.empty((0, sequence_length, feature_count), dtype=float), np.empty((0,), dtype=int), ids
    ordered = frame.sort_values(["scenario_run_id", "timestamp", "sample_id"], na_position="last")
    for scenario, group in ordered.groupby("scenario_run_id", sort=False):
        group_values = values.loc[group.index].to_numpy(dtype=float)
        group_labels = group["binary_label"].astype(int).to_numpy()
        group_ids = group["sample_id"].astype(str).tolist()
        for index, sample_id in enumerate(group_ids):
            start = max(0, index - sequence_length + 1)
            sequence = group_values[start : index + 1]
            if len(sequence) < sequence_length:
                pad = np.zeros((sequence_length - len(sequence), group_values.shape[1]), dtype=float)
                sequence = np.vstack([pad, sequence])
            X_rows.append(sequence)
            y_rows.append(int(group_labels[index]))
            ids.append(sample_id)
    return np.asarray(X_rows, dtype=float), np.asarray(y_rows, dtype=int), ids


def _write_cnn_lstm(train: Any, val: Any, test: Any, output_dir: Path, sequence_length: int) -> None:
    np = __import__("numpy")
    pd = require_pandas()
    cnn_dir = output_dir / "cnn_lstm" / "host_kernel"
    cnn_dir.mkdir(parents=True, exist_ok=True)
    feature_frame = baseline_feature_frame(pd.concat([train, val, test], ignore_index=True, sort=False))
    numeric_cols = feature_frame.apply(lambda series: pd.to_numeric(series, errors="coerce")).select_dtypes(
        include=["number", "bool"]
    ).columns.tolist()
    train_values, val_values, test_values, scaler = _standardize(train, val, test, numeric_cols)
    for split, frame, values in [("train", train, train_values), ("val", val, val_values), ("test", test, test_values)]:
        X, y, ids = _sequence_export(frame, values, sequence_length)
        np.save(cnn_dir / f"X_{split}.npy", X)
        np.save(cnn_dir / f"y_{split}.npy", y)
        role_map = dict(zip(frame["sample_id"].astype(str), frame["window_role"].astype(str)))
        pd.DataFrame(
            {
                "sequence_id": ids,
                "sample_id": ids,
                "window_role": [role_map.get(sample_id, "evaluate") for sample_id in ids],
            }
        ).to_csv(cnn_dir / f"{split}_sequence_ids.csv", index=False)
    (cnn_dir / "feature_columns.json").write_text(json.dumps(numeric_cols, ensure_ascii=True, indent=2) + "\n")
    (cnn_dir / "standardization.json").write_text(json.dumps(scaler, ensure_ascii=True, indent=2) + "\n")


def _write_tabular_splits(train: Any, val: Any, test: Any, output_dir: Path) -> None:
    pd = require_pandas()
    columns = _ordered_columns([train, val, test])
    train = train.reindex(columns=columns)
    val = val.reindex(columns=columns)
    test = test.reindex(columns=columns)
    for split, frame in [("train", train), ("val", val), ("test", test)]:
        frame.to_csv(output_dir / "splits" / f"host_kernel_{split}.csv", index=False)
        for model_dir in ["random_forest", "xgboost", "adaptive_random_forest"]:
            target = output_dir / model_dir / "host_kernel"
            target.mkdir(parents=True, exist_ok=True)
            frame.to_csv(target / f"{split}.csv", index=False)
    pd.DataFrame(
        [
            {
                "split": split,
                "rows": int(len(frame)),
                "groups": int(frame["scenario_run_id"].nunique()) if not frame.empty else 0,
                "attacks": int(frame["binary_label"].sum()) if not frame.empty else 0,
                "normal": int((frame["binary_label"].astype(int) == 0).sum()) if not frame.empty else 0,
            }
            for split, frame in [("train", train), ("val", val), ("test", test)]
        ]
    ).to_csv(output_dir / "splits" / "host_kernel_split_summary.csv", index=False)


def prepare_host_kernel_dataset(
    origin: Path,
    output_dir: Path,
    val_ratio: float = 0.15,
    test_ratio: float = 0.20,
    group_size: int = 50,
    sequence_length: int = 10,
    split_seed: int = 42,
) -> dict[str, Any]:
    pd = require_pandas()
    source = origin / "Host Events" / "EVSE-B-HPC-Kernel-Events-Combined.csv"
    if not source.exists():
        raise SystemExit(f"Missing host combined file: {source}")
    output_dir.mkdir(parents=True, exist_ok=True)
    for name in [
        "canonical",
        "splits",
        "smdevc",
        "random_forest",
        "xgboost",
        "cnn_lstm",
        "adaptive_random_forest",
    ]:
        (output_dir / name).mkdir(parents=True, exist_ok=True)

    raw = pd.read_csv(source, low_memory=False)
    kernel_columns = [column for column in _read_kernel_columns(origin) if column in raw.columns]
    frame = raw.copy()
    shifted_rows = frame.get("Unnamed: 913").map(_normalize_token).isin({"attack", "benign"})
    shifted_kernel_tail = {
        "State": "writeback_writeback_wake_background",
        "Attack": "writeback_writeback_write_inode",
        "Scenario": "writeback_writeback_write_inode_start",
        "Label": "writeback_writeback_written",
    }
    for source_column, kernel_column in shifted_kernel_tail.items():
        if source_column in frame.columns and kernel_column in frame.columns:
            frame.loc[shifted_rows, kernel_column] = frame.loc[shifted_rows, source_column]
    feature_present = raw[kernel_columns].apply(lambda series: pd.to_numeric(series, errors="coerce")).notna().any(axis=1)
    frame["binary_label"] = frame.apply(_label_row, axis=1)
    dropped = int((frame["binary_label"].isna() | ~feature_present).sum())
    frame = frame[frame["binary_label"].notna() & feature_present].copy()
    frame["binary_label"] = frame["binary_label"].astype(int)
    frame["timestamp"] = pd.to_numeric(frame.get("time"), errors="coerce")
    if frame["timestamp"].isna().all():
        frame["timestamp"] = [index * 5.0 for index in range(len(frame))]
    else:
        frame["timestamp"] = frame["timestamp"].fillna(pd.Series(range(len(frame)), index=frame.index) * 5.0)
    frame["sample_id"] = [f"host_kernel_{index:06d}" for index in range(len(frame))]
    frame["station_id"] = "EVSE-B"
    frame["source_file"] = str(source)
    frame["source_relative_path"] = str(source.relative_to(origin))
    frame["modality"] = "host"
    frame["event_type"] = "kernel_event_sample"
    frame["host_state"] = [
        _first_meaningful(row, ["State", "interface"], default="unknown") for _, row in frame.iterrows()
    ]
    frame["attack_name"] = [
        _first_meaningful(row, ["Attack", "Unnamed: 911"], default="none", allow_none=True)
        for _, row in frame.iterrows()
    ]
    frame["scenario_name"] = [
        _first_meaningful(row, ["Scenario", "Unnamed: 912"], default="benign", allow_none=True)
        for _, row in frame.iterrows()
    ]
    frame["interface"] = [
        _first_meaningful(row, ["Unnamed: 914", "interface"], default="unknown", allow_none=True)
        for _, row in frame.iterrows()
    ]
    frame["label_source"] = [
        _first_meaningful(row, ["Label", "Unnamed: 913"], default="unknown", allow_none=True)
        for _, row in frame.iterrows()
    ]
    frame["scenario_family"] = [
        _scenario_family(attack, scenario, label)
        for attack, scenario, label in zip(frame["attack_name"], frame["scenario_name"], frame["binary_label"])
    ]
    frame = _make_block_groups(frame, group_size=group_size)

    manifest = _assign_group_splits(frame, val_ratio=val_ratio, test_ratio=test_ratio, seed=split_seed)
    manifest.to_csv(output_dir / "splits" / "split_manifest.csv", index=False)
    split_map = dict(zip(manifest["group_id"], manifest["split"]))
    frame["split"] = frame["scenario_run_id"].map(split_map)
    frame["window_role"] = "evaluate"

    train_raw = frame[frame["split"] == "train"].copy()
    val_raw = frame[frame["split"] == "val"].copy()
    test_raw = frame[frame["split"] == "test"].copy()
    train_benign = train_raw[train_raw["binary_label"] == 0]
    profile = _fit_robust_profile(train_benign if not train_benign.empty else train_raw, kernel_columns)

    scored = _add_kernel_scores(frame, kernel_columns, profile)
    train_scored = scored[scored["split"] == "train"].copy()
    proxy_thresholds = _fit_proxy_thresholds(train_scored)
    scored = _add_rule_proxies(scored, proxy_thresholds)
    train = scored[scored["split"] == "train"].copy()
    val = scored[scored["split"] == "val"].copy()
    test = scored[scored["split"] == "test"].copy()
    tune = pd.concat([train, val], ignore_index=True, sort=False)

    canonical_cols = METADATA_COLUMNS + ["binary_label"] + kernel_columns + [
        "kernel_global_deviation_score",
        "kernel_file_deviation_score",
        "kernel_permission_deviation_score",
        "kernel_crypto_deviation_score",
        "kernel_compute_deviation_score",
        "kernel_memory_deviation_score",
        "kernel_network_deviation_score",
        "resource_deviation_score",
        "host_event_count",
        "syscall_read_count",
        "syscall_write_count",
        "syscall_open_count",
        "syscall_close_count",
        "file_operation_flag",
        "permission_change_flag",
        "crypto_operation_flag",
        "charging_unrelated_crypto",
        "suspicious_file_activity_proxy",
        "compute_operation_flag",
        "suspicious_compute_flag",
        "suspicious_host_activity_proxy",
    ]
    canonical_cols = [column for column in canonical_cols if column in scored.columns]
    scored[canonical_cols].to_csv(output_dir / "canonical" / "host_kernel.csv", index=False)
    (output_dir / "canonical" / "kernel_feature_columns.json").write_text(
        json.dumps(kernel_columns, ensure_ascii=True, indent=2) + "\n"
    )
    (output_dir / "canonical" / "kernel_profile.json").write_text(
        json.dumps({"robust_profile": profile, "proxy_thresholds": proxy_thresholds}, ensure_ascii=True, indent=2) + "\n"
    )

    train = train[canonical_cols]
    val = val[canonical_cols]
    test = test[canonical_cols]
    tune = tune[canonical_cols]
    _write_tabular_splits(train, val, test, output_dir)
    _write_smdevc_sets(tune, test, output_dir)
    _write_cnn_lstm(train, val, test, output_dir, sequence_length=sequence_length)

    report = {
        "mode": "host_kernel_cicevse2024",
        "origin": str(origin),
        "source_file": str(source),
        "rows_raw": int(len(raw)),
        "rows_usable": int(len(scored)),
        "rows_dropped": dropped,
        "kernel_feature_count": len(kernel_columns),
        "group_size": group_size,
        "sequence_length": sequence_length,
        "label_counts": {str(k): int(v) for k, v in scored["binary_label"].value_counts().to_dict().items()},
        "scenario_family_counts": {str(k): int(v) for k, v in scored["scenario_family"].value_counts().to_dict().items()},
        "split_counts": {
            split: {"rows": int(len(part)), "groups": int(part["scenario_run_id"].nunique())}
            for split, part in [("train", train), ("val", val), ("test", test)]
        },
        "smdevc_rule_basis": "Kernel event robust-normal profile proxies for BR-4, BR-5, and BR-7; other rules remain NotApplicable when fields are absent.",
    }
    (output_dir / "processing_report.json").write_text(json.dumps(report, ensure_ascii=True, indent=2) + "\n")
    (output_dir / "warnings.log").write_text(
        f"Dropped {dropped} malformed/unusable host rows. Kernel-only track uses {len(kernel_columns)} Readme-defined kernel columns.\n"
    )
    return report
