from __future__ import annotations

import json
import ipaddress
from pathlib import Path
from typing import Any

from .adapters import infer_binary_label_from_text, safe_get, scenario_from_path, station_from_path
from .schema_discovery import DiscoveryOverrides, discover_files, require_pandas, run_schema_discovery
from .splitting import assign_group_splits, assert_no_group_leakage
from .windowing import window_network_frame


def _read_table(path: Path):
    pd = require_pandas()
    if path.suffix.lower() == ".csv":
        return pd.read_csv(path, low_memory=False)
    return pd.read_excel(path)


def _to_numeric_series(series: Any):
    pd = require_pandas()
    return pd.to_numeric(series, errors="coerce")


def _parse_time_series(series: Any, column_name: str | None = None):
    pd = require_pandas()
    numeric = pd.to_numeric(series, errors="coerce")
    if numeric.notna().sum() >= max(1, int(len(series) * 0.5)):
        if column_name and "ms" in column_name.lower():
            return numeric / 1000.0
        magnitude = numeric.dropna().abs().median() if numeric.notna().any() else 0
        if magnitude > 1e11:
            return numeric / 1000.0
        return numeric
    return pd.to_datetime(series, errors="coerce").astype("int64") / 1e9


def _is_private_ip(value: Any) -> bool:
    try:
        return ipaddress.ip_address(str(value)).is_private
    except ValueError:
        return False


def _infer_station_ip(df: Any) -> str | None:
    pd = require_pandas()
    if {"dst_ip", "dst_port"}.issubset(df.columns):
        candidates = df[df["dst_ip"].map(_is_private_ip)].copy()
        if not candidates.empty:
            grouped = candidates.groupby("dst_ip", dropna=True)["dst_port"].agg(["count", "nunique"])
            strong = grouped[(grouped["count"] >= max(1, len(df) * 0.5)) | (grouped["nunique"] >= 3)]
            if not strong.empty:
                return str(strong.sort_values(["count", "nunique"], ascending=False).index[0])
    values = []
    for column in ["src_ip", "dst_ip"]:
        if column in df.columns:
            values.extend(str(value) for value in df[column].dropna().tolist() if _is_private_ip(value))
    if not values:
        return None
    counts = pd.Series(values).value_counts()
    return str(counts.index[0]) if not counts.empty else None


def _protocol_name(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    mapping = {"6": "TCP", "6.0": "TCP", "17": "UDP", "17.0": "UDP", "1": "ICMP", "1.0": "ICMP", "58": "ICMPV6", "58.0": "ICMPV6"}
    return mapping.get(text.upper(), text.upper() or None)


def _label_to_binary(value: Any, path: Path) -> int:
    inferred = infer_binary_label_from_text(str(value) if value is not None else None, path.name)
    return int(inferred) if inferred is not None else 0


def _role_selected(roles: dict[str, Any], modality: str, role: str) -> str | None:
    return roles.get(modality, {}).get(role, {}).get("selected")


def _canonical_network_file(path: Path, origin: Path, roles: dict[str, Any]):
    pd = require_pandas()
    df = _read_table(path)
    out = pd.DataFrame(index=df.index)
    station = station_from_path(str(path))
    scenario = scenario_from_path(str(path))
    label_col = _role_selected(roles, "network", "label")
    time_col = _role_selected(roles, "network", "timestamp") or _role_selected(roles, "network", "start_time")
    out["source_file"] = str(path)
    out["source_relative_path"] = str(path.relative_to(origin)) if path.is_relative_to(origin) else str(path)
    out["station_id"] = station
    out["scenario_run_id"] = scenario
    out["sample_id"] = [f"{scenario}:r{index}" for index in range(len(df))]
    out["timestamp"] = _parse_time_series(df[time_col], time_col) if time_col in df.columns else None
    out["modality"] = "network"
    out["event_type"] = "row"
    out["binary_label"] = (
        df[label_col].map(lambda value: _label_to_binary(value, path)) if label_col in df.columns else _label_to_binary(None, path)
    )
    column_map = {
        "src_ip": _role_selected(roles, "network", "src_ip"),
        "dst_ip": _role_selected(roles, "network", "dst_ip"),
        "src_port": _role_selected(roles, "network", "src_port"),
        "dst_port": _role_selected(roles, "network", "dst_port"),
        "protocol": _role_selected(roles, "network", "protocol"),
        "service_name": _role_selected(roles, "network", "service"),
        "packet_count": _role_selected(roles, "network", "packet"),
        "byte_count": _role_selected(roles, "network", "byte"),
        "flow_count": _role_selected(roles, "network", "flow"),
        "request_count": _role_selected(roles, "network", "request"),
        "connection_rate": _role_selected(roles, "network", "connection"),
    }
    for canonical, source in column_map.items():
        if source in df.columns:
            out[canonical] = df[source]
        else:
            out[canonical] = None
    if "bidirectional_packets" in df.columns:
        out["packet_count"] = df["bidirectional_packets"]
    if "bidirectional_bytes" in df.columns:
        out["byte_count"] = df["bidirectional_bytes"]
    if "application_name" in df.columns:
        out["service_name"] = df["application_name"]
    if "protocol" in out.columns:
        out["protocol"] = out["protocol"].map(_protocol_name)
    out["protected_station_ip"] = _infer_station_ip(df)
    flow_fields = {
        "tcp_syn": ["src2dst_syn_packets", "bidirectional_syn_packets"],
        "tcp_ack": ["src2dst_ack_packets", "bidirectional_ack_packets"],
        "tcp_rst": ["src2dst_rst_packets", "bidirectional_rst_packets"],
        "tcp_fin": ["src2dst_fin_packets", "bidirectional_fin_packets"],
        "tcp_psh": ["src2dst_psh_packets", "bidirectional_psh_packets"],
        "syn_count": ["bidirectional_syn_packets", "src2dst_syn_packets"],
        "ack_count": ["bidirectional_ack_packets", "src2dst_ack_packets"],
        "rst_count": ["bidirectional_rst_packets", "src2dst_rst_packets"],
        "fin_count": ["bidirectional_fin_packets", "src2dst_fin_packets"],
    }
    for target, candidates in flow_fields.items():
        source = next((column for column in candidates if column in df.columns), None)
        out[target] = df[source] if source is not None else None
    for numeric in ["src_port", "dst_port", "packet_count", "byte_count", "flow_count", "request_count", "connection_rate"]:
        if numeric in out.columns:
            out[numeric] = _to_numeric_series(out[numeric])
    for numeric in ["tcp_syn", "tcp_ack", "tcp_rst", "tcp_fin", "tcp_psh", "syn_count", "ack_count", "rst_count", "fin_count"]:
        if numeric in out.columns:
            out[numeric] = _to_numeric_series(out[numeric]).fillna(0)
    if "flow_count" in out.columns:
        out["flow_count"] = out["flow_count"].fillna(1)
    else:
        out["flow_count"] = 1
    return out


def _write_split_exports(df: Any, output_dir: Path, split_manifest: Any, sequence_length: int, sequence_stride: int) -> None:
    pd = require_pandas()
    import numpy as np  # type: ignore

    split_map = dict(zip(split_manifest["group_id"], split_manifest["split"]))
    df = df.copy()
    df["split"] = df["scenario_run_id"].map(split_map)
    split_rows = []
    for split in ["train", "val", "test"]:
        split_df = df[df["split"] == split].copy()
        split_df.to_csv(output_dir / "splits" / f"network_only_{split}.csv", index=False)
        for model_dir in ["random_forest", "xgboost"]:
            (output_dir / model_dir / "network_only").mkdir(parents=True, exist_ok=True)
            split_df.to_csv(output_dir / model_dir / "network_only" / f"{split}.csv", index=False)
        if split == "test":
            smdevc_dir = output_dir / "smdevc" / "network_only"
            smdevc_dir.mkdir(parents=True, exist_ok=True)
            labels = split_df[["sample_id", "scenario_run_id", "binary_label"]].copy()
            metadata_cols = [column for column in ["sample_id", "station_id", "scenario_run_id", "source_file"] if column in split_df.columns]
            split_df.drop(columns=["binary_label"], errors="ignore").to_csv(smdevc_dir / "test.csv", index=False)
            labels.to_csv(smdevc_dir / "test_labels.csv", index=False)
            split_df[metadata_cols].to_csv(smdevc_dir / "test_metadata.csv", index=False)
        split_rows.append({"split": split, "rows": int(len(split_df)), "groups": int(split_df["scenario_run_id"].nunique())})

    cnn_dir = output_dir / "cnn_lstm" / "network_only"
    cnn_dir.mkdir(parents=True, exist_ok=True)
    feature_df = df.drop(columns=["binary_label", "split"], errors="ignore")
    numeric_cols = feature_df.select_dtypes(include=["number", "bool"]).columns.tolist()
    for split in ["train", "val", "test"]:
        split_df = df[df["split"] == split].sort_values(["scenario_run_id", "timestamp", "sample_id"], na_position="last")
        X_rows = []
        y_rows = []
        ids = []
        for scenario, group in split_df.groupby("scenario_run_id", sort=False):
            values = group[numeric_cols].fillna(0).to_numpy(dtype=float)
            labels = group["binary_label"].fillna(0).to_numpy(dtype=int)
            if len(values) < sequence_length:
                continue
            for start in range(0, len(values) - sequence_length + 1, sequence_stride):
                end = start + sequence_length
                X_rows.append(values[start:end])
                y_rows.append(int(labels[start:end].max()))
                ids.append(f"{scenario}:seq{start}")
        np.save(cnn_dir / f"X_{split}.npy", np.asarray(X_rows, dtype=float))
        np.save(cnn_dir / f"y_{split}.npy", np.asarray(y_rows, dtype=int))
        pd.DataFrame({"sequence_id": ids}).to_csv(cnn_dir / f"{split}_sequence_ids.csv", index=False)

    pd.DataFrame(split_rows).to_csv(output_dir / "splits" / "split_summary.csv", index=False)


def prepare_dataset(
    origin: Path,
    output_dir: Path,
    overrides: DiscoveryOverrides | None = None,
    strict: bool = False,
    schema_only: bool = False,
    window_size_sec: float = 1.0,
    val_ratio: float = 0.15,
    test_ratio: float = 0.20,
    sequence_length: int = 30,
    sequence_stride: int = 1,
) -> dict[str, Any]:
    pd = require_pandas()
    output_dir.mkdir(parents=True, exist_ok=True)
    for name in ["canonical", "splits", "smdevc", "random_forest", "xgboost", "cnn_lstm", "online_ml"]:
        (output_dir / name).mkdir(parents=True, exist_ok=True)
    discovery = run_schema_discovery(origin, output_dir, overrides=overrides, strict=strict)
    if schema_only:
        report = {
            "schema_only": True,
            "origin": str(origin),
            "network_files": sum(1 for row in discovery.file_summaries if row.get("modality") == "network"),
            "warnings": discovery.warnings,
        }
        (output_dir / "processing_report.json").write_text(json.dumps(report, ensure_ascii=True, indent=2) + "\n")
        return report

    files_by_modality, warnings = discover_files(origin)
    all_warnings = list(discovery.warnings) + list(warnings)
    network_files = files_by_modality["network"]
    if not network_files:
        raise SystemExit("No network files found. Expected dataset_origin/Network Traffic/csv or Network Traffic/**/csv.")

    canonical_parts = []
    for path in network_files:
        try:
            canonical_parts.append(_canonical_network_file(path, origin, discovery.inferred_roles))
        except Exception as exc:
            message = f"Failed to canonicalize {path}: {exc}"
            if strict:
                raise
            all_warnings.append(message)
    if not canonical_parts:
        raise SystemExit("No network files could be canonicalized")
    canonical_network = pd.concat(canonical_parts, ignore_index=True)
    canonical_network.to_csv(output_dir / "canonical" / "network.csv", index=False)
    windowed = window_network_frame(canonical_network, window_size_sec=window_size_sec)
    windowed.to_csv(output_dir / "canonical" / "network_windows.csv", index=False)

    group_info = []
    for scenario, group in windowed.groupby("scenario_run_id"):
        start = None
        if "timestamp" in group.columns and group["timestamp"].notna().any():
            start = float(pd.to_numeric(group["timestamp"], errors="coerce").min())
        group_info.append((str(scenario), start, int(len(group))))
    assignments = assign_group_splits(group_info, val_ratio=val_ratio, test_ratio=test_ratio)
    split_manifest = pd.DataFrame(
        [
            {"group_id": item.group_id, "split": item.split, "group_start": item.group_start, "group_size": item.group_size}
            for item in assignments
        ]
    )
    split_manifest.to_csv(output_dir / "splits" / "split_manifest.csv", index=False)
    _write_split_exports(windowed, output_dir, split_manifest, sequence_length, sequence_stride)

    leakage_rows = []
    for _, row in split_manifest.iterrows():
        leakage_rows.append({"scenario_run_id": row["group_id"], "split": row["split"]})
    assert_no_group_leakage(leakage_rows)

    multimodal_possible = False
    multimodal_reason = "Host/power files were discovered but automatic temporal alignment is not implemented; using network_only"
    if not files_by_modality["host"] or not files_by_modality["power"]:
        multimodal_reason = "Host or power modality files are missing; using network_only"
    all_warnings.append(multimodal_reason)
    report = {
        "schema_only": False,
        "origin": str(origin),
        "network_files": len(network_files),
        "host_files": len(files_by_modality["host"]),
        "power_files": len(files_by_modality["power"]),
        "canonical_network_rows": int(len(canonical_network)),
        "network_window_rows": int(len(windowed)),
        "split_groups": split_manifest["split"].value_counts().to_dict(),
        "multimodal_available": multimodal_possible,
        "multimodal_reason": multimodal_reason,
        "warnings": all_warnings,
    }
    (output_dir / "warnings.log").write_text("\n".join(all_warnings) + ("\n" if all_warnings else ""))
    (output_dir / "processing_report.json").write_text(json.dumps(report, ensure_ascii=True, indent=2) + "\n")
    return report
