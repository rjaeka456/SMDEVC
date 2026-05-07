from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Any

from smdevc_project.baselines.features import baseline_feature_frame

from .schema_discovery import require_pandas
from .splitting import assert_no_group_leakage


POWER_COLUMNS = ["shunt_voltage_mv", "bus_voltage_v", "current_a", "power_w"]
METADATA_COLUMNS = [
    "sample_id",
    "timestamp",
    "source_index",
    "station_id",
    "session_id",
    "scenario_run_id",
    "source_file",
    "source_relative_path",
    "modality",
    "event_type",
    "power_state",
    "attack_name",
    "scenario_name",
    "scenario_family",
    "interface",
    "label_source",
    "split",
    "window_role",
]


def _clean_text(value: Any) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    if text.lower() in {"nan", "null"}:
        return ""
    return text


def _normalize_token(value: Any) -> str:
    return _clean_text(value).lower().replace(" ", "_")


def _label_to_binary(value: Any) -> int | None:
    label = _normalize_token(value)
    if label == "attack":
        return 1
    if label == "benign":
        return 0
    return None


def _scenario_family(attack: str, scenario: str, label: int) -> str:
    if label == 0:
        return "benign"
    scenario_norm = _normalize_token(scenario)
    attack_norm = _normalize_token(attack)
    if scenario_norm in {"recon", "dos", "cryptojacking", "backdoor", "host-attack", "host_attack"}:
        return "backdoor" if scenario_norm in {"host-attack", "host_attack"} and "backdoor" in attack_norm else scenario_norm.replace("-", "_")
    if "crypto" in attack_norm:
        return "cryptojacking"
    if "backdoor" in attack_norm:
        return "backdoor"
    if any(token in attack_norm for token in ["flood", "slowloris"]):
        return "dos"
    return "recon"


def _numeric_frame(frame: Any, columns: list[str]) -> Any:
    out = frame.reindex(columns=columns)
    return out.apply(lambda series: __import__("pandas").to_numeric(series, errors="coerce")).fillna(0.0)


def _parse_timestamps(frame: Any) -> Any:
    pd = require_pandas()
    parsed = pd.to_datetime(frame["time"], errors="coerce")
    if parsed.notna().any():
        seconds = parsed.astype("int64") / 1e9
        duplicate_offset = frame.groupby("time", sort=False).cumcount()
        seconds = seconds.where(parsed.notna(), frame["source_index"].astype(float))
        return seconds + duplicate_offset.astype(float)
    return frame["source_index"].astype(float)


def _make_block_groups(frame: Any, group_size: int) -> Any:
    pd = require_pandas()
    out = frame.copy()
    base = (
        out["power_state"].astype(str)
        + "|"
        + out["scenario_family"].astype(str)
        + "|"
        + out["attack_name"].astype(str)
        + "|"
        + out["interface"].astype(str)
    )
    out["_base_group"] = base
    blocks = []
    for _, group in out.groupby("_base_group", sort=False):
        order = group.sort_values(["timestamp", "source_index"], na_position="last")
        local = pd.Series(range(len(order)), index=order.index)
        blocks.append((local // max(1, group_size)).astype(int))
    block_index = pd.concat(blocks).sort_index()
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
            power_state=("power_state", "first"),
            group_size=("sample_id", "count"),
            group_start=("timestamp", "min"),
        )
        .sort_values(["scenario_family", "power_state", "scenario_run_id"])
    )
    rows = []
    for _, stratum in groups.groupby(["binary_label", "scenario_family", "power_state"], sort=False):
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
                    "power_state": row["power_state"],
                    "group_start": float(row["group_start"]),
                    "group_size": int(row["group_size"]),
                }
            )
    manifest = pd.DataFrame(rows)
    assert_no_group_leakage(
        [{"scenario_run_id": row["group_id"], "split": row["split"]} for _, row in manifest.iterrows()]
    )
    return manifest


def _add_power_features(frame: Any) -> Any:
    pd = require_pandas()
    out = frame.copy()
    out["shunt_voltage_mv"] = pd.to_numeric(out["shunt_voltage"], errors="coerce")
    out["bus_voltage_v"] = pd.to_numeric(out["bus_voltage_V"], errors="coerce")
    out["voltage_v"] = out["bus_voltage_v"]
    out["current_a"] = pd.to_numeric(out["current_mA"], errors="coerce") / 1000.0
    out["power_w"] = pd.to_numeric(out["power_mW"], errors="coerce") / 1000.0
    out["power_mean"] = out["power_w"]
    out["power_max"] = out["power_w"]
    ordered = out.sort_values(["scenario_run_id", "timestamp", "source_index"], na_position="last").copy()
    group = ordered.groupby("scenario_run_id", sort=False)
    for column in ["power_w", "current_a", "voltage_v", "shunt_voltage_mv"]:
        ordered[f"{column}_delta_abs"] = group[column].diff().abs().fillna(0.0)
        ordered[f"{column}_rolling_mean_10"] = group[column].transform(lambda series: series.rolling(10, min_periods=1).mean())
        ordered[f"{column}_rolling_std_10"] = (
            group[column].transform(lambda series: series.rolling(10, min_periods=2).std()).fillna(0.0)
        )
    ordered["power_std"] = ordered["power_w_rolling_std_10"]
    return ordered.sort_index()


def _power_profile_columns(frame: Any) -> list[str]:
    columns = []
    for column in frame.columns:
        name = str(column)
        if name in {"shunt_voltage_mv", "bus_voltage_v", "voltage_v", "current_a", "power_w"}:
            columns.append(name)
        elif name.endswith("_delta_abs") or name.endswith("_rolling_mean_10") or name.endswith("_rolling_std_10"):
            columns.append(name)
    return columns


def _fit_robust_profile(frame: Any, columns: list[str]) -> dict[str, dict[str, dict[str, float]]]:
    pd = require_pandas()

    def fit_one(part: Any) -> dict[str, dict[str, float]]:
        numeric = _numeric_frame(part, columns)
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

    profile = {"global": fit_one(frame)}
    for state, group in frame.groupby("power_state", sort=False):
        if len(group) >= 10:
            profile[str(state)] = fit_one(group)
    return profile


def _apply_robust_scores(frame: Any, columns: list[str], profile: dict[str, dict[str, dict[str, float]]]) -> Any:
    pd = require_pandas()
    np = __import__("numpy")
    out = frame.copy()
    numeric = _numeric_frame(out, columns)
    scores = pd.Series(0.0, index=out.index)
    power_scores = pd.Series(0.0, index=out.index)
    current_scores = pd.Series(0.0, index=out.index)
    voltage_scores = pd.Series(0.0, index=out.index)
    for state, indices in out.groupby("power_state", sort=False).groups.items():
        state_profile = profile.get(str(state), profile["global"])
        median = pd.Series(state_profile["median"]).reindex(columns).fillna(0.0)
        scale = pd.Series(state_profile["scale"]).reindex(columns).replace(0, 1.0).fillna(1.0)
        z = (numeric.loc[indices] - median).abs() / scale
        count = max(1, min(5, z.shape[1]))
        scores.loc[indices] = np.partition(z.to_numpy(dtype=float), z.shape[1] - count, axis=1)[:, -count:].mean(axis=1)
        power_cols = [column for column in columns if "power_w" in column]
        current_cols = [column for column in columns if "current_a" in column]
        voltage_cols = [column for column in columns if "voltage" in column]
        power_scores.loc[indices] = z.reindex(columns=power_cols).max(axis=1).fillna(0.0)
        current_scores.loc[indices] = z.reindex(columns=current_cols).max(axis=1).fillna(0.0)
        voltage_scores.loc[indices] = z.reindex(columns=voltage_cols).max(axis=1).fillna(0.0)
    out["power_deviation_score"] = scores
    out["power_component_deviation_score"] = power_scores
    out["current_deviation_score"] = current_scores
    out["voltage_deviation_score"] = voltage_scores
    return out


def _fit_proxy_thresholds(train: Any) -> dict[str, float]:
    benign = train[train["binary_label"].astype(int) == 0]
    source = benign if not benign.empty else train
    return {
        "power_deviation_score": max(3.0, float(source["power_deviation_score"].quantile(0.995))),
        "power_component_deviation_score": max(3.0, float(source["power_component_deviation_score"].quantile(0.995))),
    }


def _add_rule_proxies(frame: Any, thresholds: dict[str, float]) -> Any:
    out = frame.copy()
    out["power_spike_proxy"] = (
        out["power_component_deviation_score"] > thresholds["power_component_deviation_score"]
    ) & (out["power_deviation_score"] > thresholds["power_deviation_score"])
    return out


def _ordered_columns(frames: list[Any]) -> list[str]:
    columns: list[str] = []
    for frame in frames:
        for column in frame.columns:
            if column not in columns:
                columns.append(column)
    return columns


def _write_smdevc_sets(tune: Any, test: Any, output_dir: Path) -> None:
    smdevc_dir = output_dir / "smdevc" / "power_only"
    smdevc_dir.mkdir(parents=True, exist_ok=True)

    def write_set(name: str, frame: Any) -> None:
        label_cols = ["sample_id", "scenario_run_id", "binary_label", "scenario_family", "attack_name", "window_role"]
        metadata_cols = [
            "sample_id",
            "station_id",
            "scenario_run_id",
            "power_state",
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
    for _, group in ordered.groupby("scenario_run_id", sort=False):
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
    cnn_dir = output_dir / "cnn_lstm" / "power_only"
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
        frame.to_csv(output_dir / "splits" / f"power_only_{split}.csv", index=False)
        for model_dir in ["random_forest", "xgboost", "adaptive_random_forest"]:
            target = output_dir / model_dir / "power_only"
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
    ).to_csv(output_dir / "splits" / "power_only_split_summary.csv", index=False)


def prepare_power_consumption_dataset(
    origin: Path,
    output_dir: Path,
    val_ratio: float = 0.15,
    test_ratio: float = 0.20,
    group_size: int = 600,
    sequence_length: int = 10,
    split_seed: int = 42,
) -> dict[str, Any]:
    pd = require_pandas()
    source = origin / "Power Consumption" / "EVSE-B-PowerCombined.csv"
    if not source.exists():
        raise SystemExit(f"Missing power combined file: {source}")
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

    raw = pd.read_csv(source, encoding="utf-8-sig", low_memory=False)
    frame = raw.copy()
    frame["binary_label"] = frame["Label"].map(_label_to_binary)
    feature_present = frame[["shunt_voltage", "bus_voltage_V", "current_mA", "power_mW"]].apply(
        lambda series: pd.to_numeric(series, errors="coerce")
    ).notna().any(axis=1)
    dropped = int((frame["binary_label"].isna() | ~feature_present).sum())
    frame = frame[frame["binary_label"].notna() & feature_present].copy()
    frame["binary_label"] = frame["binary_label"].astype(int)
    frame["source_index"] = range(len(frame))
    frame["timestamp"] = _parse_timestamps(frame)
    frame["sample_id"] = [f"power_{index:06d}" for index in range(len(frame))]
    frame["station_id"] = "EVSE-B"
    frame["source_file"] = str(source)
    frame["source_relative_path"] = str(source.relative_to(origin))
    frame["modality"] = "power"
    frame["event_type"] = "power_sample"
    frame["power_state"] = frame["State"].map(_clean_text).replace({"": "unknown"})
    frame["attack_name"] = frame["Attack"].map(_clean_text).replace({"": "none"})
    frame["scenario_name"] = frame["Attack-Group"].map(_clean_text).replace({"": "benign"})
    frame["interface"] = frame["interface"].map(_clean_text).replace({"": "unknown"})
    frame["label_source"] = frame["Label"].map(_clean_text)
    frame["scenario_family"] = [
        _scenario_family(attack, scenario, label)
        for attack, scenario, label in zip(frame["attack_name"], frame["scenario_name"], frame["binary_label"])
    ]
    frame = _make_block_groups(frame, group_size=group_size)
    frame = _add_power_features(frame)

    manifest = _assign_group_splits(frame, val_ratio=val_ratio, test_ratio=test_ratio, seed=split_seed)
    manifest.to_csv(output_dir / "splits" / "split_manifest.csv", index=False)
    split_map = dict(zip(manifest["group_id"], manifest["split"]))
    frame["split"] = frame["scenario_run_id"].map(split_map)
    frame["window_role"] = "evaluate"

    train_raw = frame[frame["split"] == "train"].copy()
    train_benign = train_raw[train_raw["binary_label"] == 0]
    profile_columns = _power_profile_columns(frame)
    profile = _fit_robust_profile(train_benign if not train_benign.empty else train_raw, profile_columns)
    scored = _apply_robust_scores(frame, profile_columns, profile)
    train_scored = scored[scored["split"] == "train"].copy()
    proxy_thresholds = _fit_proxy_thresholds(train_scored)
    scored = _add_rule_proxies(scored, proxy_thresholds)

    train = scored[scored["split"] == "train"].copy()
    val = scored[scored["split"] == "val"].copy()
    test = scored[scored["split"] == "test"].copy()
    tune = pd.concat([train, val], ignore_index=True, sort=False)

    derived_cols = [
        column
        for column in scored.columns
        if column in POWER_COLUMNS
        or column in {"voltage_v", "power_mean", "power_max", "power_std"}
        or column.endswith("_delta_abs")
        or column.endswith("_rolling_mean_10")
        or column.endswith("_rolling_std_10")
        or column.endswith("_deviation_score")
        or column == "power_spike_proxy"
    ]
    canonical_cols = [column for column in METADATA_COLUMNS + ["binary_label"] + derived_cols if column in scored.columns]
    scored[canonical_cols].to_csv(output_dir / "canonical" / "power_only.csv", index=False)
    (output_dir / "canonical" / "power_profile.json").write_text(
        json.dumps(
            {"profile_columns": profile_columns, "robust_profile": profile, "proxy_thresholds": proxy_thresholds},
            ensure_ascii=True,
            indent=2,
        )
        + "\n"
    )

    train = train[canonical_cols]
    val = val[canonical_cols]
    test = test[canonical_cols]
    tune = tune[canonical_cols]
    _write_tabular_splits(train, val, test, output_dir)
    _write_smdevc_sets(tune, test, output_dir)
    _write_cnn_lstm(train, val, test, output_dir, sequence_length=sequence_length)

    report = {
        "mode": "power_consumption_cicevse2024",
        "origin": str(origin),
        "source_file": str(source),
        "rows_raw": int(len(raw)),
        "rows_usable": int(len(scored)),
        "rows_dropped": dropped,
        "power_feature_count": len(derived_cols),
        "group_size": group_size,
        "sequence_length": sequence_length,
        "label_counts": {str(k): int(v) for k, v in scored["binary_label"].value_counts().to_dict().items()},
        "scenario_family_counts": {str(k): int(v) for k, v in scored["scenario_family"].value_counts().to_dict().items()},
        "split_counts": {
            split: {"rows": int(len(part)), "groups": int(part["scenario_run_id"].nunique())}
            for split, part in [("train", train), ("val", val), ("test", test)]
        },
        "smdevc_rule_basis": "Power/current/voltage robust-normal profile proxies for BR-7; other rules remain NotApplicable when fields are absent.",
    }
    (output_dir / "processing_report.json").write_text(json.dumps(report, ensure_ascii=True, indent=2) + "\n")
    (output_dir / "warnings.log").write_text(
        f"Dropped {dropped} malformed/unusable power rows. Power-only track uses train-benign robust profiles by state.\n"
    )
    return report
