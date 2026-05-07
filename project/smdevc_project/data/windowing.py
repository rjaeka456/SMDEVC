from __future__ import annotations

import ipaddress
from typing import Any


def _first_non_null(series: Any) -> Any:
    values = series.dropna()
    if len(values) == 0:
        return None
    return values.iloc[0]


def _numeric(frame: Any, column: str, default: float = 0.0) -> Any:
    pd = __import__("pandas")
    if column not in frame.columns:
        return pd.Series(default, index=frame.index, dtype=float)
    return pd.to_numeric(frame[column], errors="coerce").fillna(default)


def _sum(frame: Any, column: str, default: float = 0.0) -> float:
    return float(_numeric(frame, column, default=default).sum())


def _is_private_ip(value: Any) -> bool:
    try:
        return ipaddress.ip_address(str(value)).is_private
    except ValueError:
        return False


def _infer_station_ip(frame: Any) -> str | None:
    pd = __import__("pandas")
    if {"dst_ip", "dst_port"}.issubset(frame.columns):
        private_dst = frame[frame["dst_ip"].map(_is_private_ip)].copy()
        if not private_dst.empty:
            grouped = private_dst.groupby("dst_ip", dropna=True)["dst_port"].agg(["count", "nunique"])
            strong = grouped[(grouped["count"] >= max(1, len(frame) * 0.5)) | (grouped["nunique"] >= 3)]
            if not strong.empty:
                return str(strong.sort_values(["count", "nunique"], ascending=False).index[0])
    values: list[str] = []
    for column in ["src_ip", "dst_ip"]:
        if column in frame.columns:
            values.extend(str(value) for value in frame[column].dropna().tolist() if _is_private_ip(value))
    if not values:
        return None
    counts = pd.Series(values).value_counts()
    return str(counts.index[0]) if not counts.empty else None


def _normal_protocol(value: Any) -> str:
    text = str(value or "").strip().upper()
    return {
        "6": "TCP",
        "6.0": "TCP",
        "17": "UDP",
        "17.0": "UDP",
        "1": "ICMP",
        "1.0": "ICMP",
        "58": "ICMPV6",
        "58.0": "ICMPV6",
    }.get(text, text)


def _protocol_mask(frame: Any, names: set[str]) -> Any:
    pd = __import__("pandas")
    if frame.empty or "protocol" not in frame.columns:
        return pd.Series(False, index=frame.index)
    accepted = {name.upper() for name in names}
    return frame["protocol"].map(_normal_protocol).isin(accepted)


def _port_set(frame: Any) -> set[int]:
    if frame.empty or "dst_port" not in frame.columns:
        return set()
    ports: set[int] = set()
    for value in frame["dst_port"].dropna().tolist():
        try:
            ports.add(int(float(value)))
        except (TypeError, ValueError):
            continue
    return ports


def _port_list(ports: set[int]) -> str:
    return ",".join(str(port) for port in sorted(ports))


def _service_set(frame: Any) -> set[str]:
    if frame.empty or "service_name" not in frame.columns:
        return set()
    services: set[str] = set()
    for value in frame["service_name"].dropna().astype(str).tolist():
        text = value.strip()
        if text:
            services.add(text)
    return services


def _prepare_network_rows(df: Any) -> Any:
    pd = __import__("pandas")
    df = df.copy()
    if "protocol" in df.columns:
        df["protocol"] = df["protocol"].map(_normal_protocol)
    for column in ["src_port", "dst_port", "packet_count", "byte_count", "flow_count"]:
        if column in df.columns:
            df[column] = pd.to_numeric(df[column], errors="coerce")
    if "flow_count" not in df.columns:
        df["flow_count"] = 1.0
    df["flow_count"] = df["flow_count"].fillna(1.0)
    if "packet_count" not in df.columns:
        df["packet_count"] = 1.0
    df["packet_count"] = df["packet_count"].fillna(1.0)
    if "byte_count" not in df.columns:
        df["byte_count"] = 0.0
    df["byte_count"] = df["byte_count"].fillna(0.0)
    for target, fallback in [
        ("tcp_syn", "syn_count"),
        ("tcp_ack", "ack_count"),
        ("tcp_rst", "rst_count"),
        ("tcp_fin", "fin_count"),
    ]:
        if target not in df.columns and fallback in df.columns:
            df[target] = df[fallback]
        df[target] = _numeric(df, target, default=0.0)
    for target, fallback in [
        ("syn_count", "tcp_syn"),
        ("ack_count", "tcp_ack"),
        ("rst_count", "tcp_rst"),
        ("fin_count", "tcp_fin"),
    ]:
        if target not in df.columns:
            df[target] = df[fallback]
        df[target] = _numeric(df, target, default=0.0)

    if "protected_station_ip" in df.columns:
        df["_station_ip"] = df["protected_station_ip"]
    elif "station_ip" in df.columns:
        df["_station_ip"] = df["station_ip"]
    else:
        df["_station_ip"] = None
        if "scenario_run_id" in df.columns and {"src_ip", "dst_ip"}.issubset(df.columns):
            inferred = {scenario: _infer_station_ip(group) for scenario, group in df.groupby("scenario_run_id", dropna=False)}
            df["_station_ip"] = df["scenario_run_id"].map(inferred)

    key_parts = []
    for column in ["src_ip", "dst_ip", "src_port", "dst_port", "protocol"]:
        if column in df.columns:
            key_parts.append(df[column].astype(str))
    if key_parts:
        flow_key = key_parts[0]
        for part in key_parts[1:]:
            flow_key = flow_key + "|" + part
        df["_flow_key"] = flow_key
    else:
        df["_flow_key"] = df.index.astype(str)
    return df


def _inbound_mask(frame: Any) -> Any:
    pd = __import__("pandas")
    if frame.empty or "dst_ip" not in frame.columns or "_station_ip" not in frame.columns:
        return pd.Series(False, index=frame.index)
    station = frame["_station_ip"].fillna("").astype(str)
    return station.ne("") & frame["dst_ip"].astype(str).eq(station)


def _access_mask(frame: Any) -> Any:
    inbound = _inbound_mask(frame)
    syn = _numeric(frame, "tcp_syn", default=0.0)
    ack = _numeric(frame, "tcp_ack", default=0.0)
    tcp_probe = _protocol_mask(frame, {"TCP"}) & syn.gt(0) & ack.eq(0)
    connectionless = _protocol_mask(frame, {"UDP", "ICMP", "ICMPV6"})
    return inbound & (tcp_probe | connectionless)


def _aggregate_window(group: Any, group_cols: list[str], window_size_sec: float) -> dict[str, Any]:
    inbound = group[_inbound_mask(group)]
    access = group[_access_mask(group)]
    packet_count = _sum(group, "packet_count")
    flow_count = _sum(group, "flow_count")
    byte_count = _sum(group, "byte_count")
    inbound_packet_count = _sum(inbound, "packet_count")
    inbound_flow_count = _sum(inbound, "flow_count")
    access_packet_count = _sum(access, "packet_count")
    access_flow_count = _sum(access, "flow_count")
    dst_ports = _port_set(group)
    services = _service_set(group)
    inbound_dst_ports = _port_set(inbound)
    inbound_services = _service_set(inbound)
    access_dst_ports = _port_set(access)
    access_services = _service_set(access)
    row = {
        "timestamp": _first_non_null(group["timestamp"]) if "timestamp" in group else None,
        "binary_label": int(_numeric(group, "binary_label", default=0).max()) if "binary_label" in group else 0,
        "src_port": _first_non_null(group["src_port"]) if "src_port" in group else None,
        "dst_port": _first_non_null(group["dst_port"]) if "dst_port" in group else None,
        "protocol": _first_non_null(group["protocol"]) if "protocol" in group else None,
        "service_name": _first_non_null(group["service_name"].astype(str)) if "service_name" in group else None,
        "packet_count": packet_count,
        "byte_count": byte_count,
        "flow_count": flow_count,
        "syn_count": _sum(group, "syn_count"),
        "ack_count": _sum(group, "ack_count"),
        "rst_count": _sum(group, "rst_count"),
        "fin_count": _sum(group, "fin_count"),
        "tcp_payload_bytes": _sum(group, "tcp_payload_bytes"),
        "untrusted_peer_packet_count": _sum(group, "untrusted_peer_packet_count"),
        "untrusted_peer_flow_count": _sum(group, "untrusted_peer_flow_count"),
        "unique_dst_ports": len(dst_ports),
        "unique_services": len(services),
        "inbound_packet_count": inbound_packet_count,
        "inbound_flow_count": inbound_flow_count,
        "inbound_unique_dst_ports": len(inbound_dst_ports),
        "inbound_unique_services": len(inbound_services),
        "inbound_dst_ports": _port_list(inbound_dst_ports),
        "inbound_access_packet_count": access_packet_count,
        "inbound_access_flow_count": access_flow_count,
        "inbound_access_unique_dst_ports": len(access_dst_ports),
        "inbound_access_unique_services": len(access_services),
        "inbound_access_dst_ports": _port_list(access_dst_ports),
        "packet_rate": packet_count / window_size_sec,
        "flow_rate": flow_count / window_size_sec,
        "inbound_packet_rate": inbound_packet_count / window_size_sec,
        "inbound_flow_rate": inbound_flow_count / window_size_sec,
        "inbound_access_packet_rate": access_packet_count / window_size_sec,
        "inbound_access_flow_rate": access_flow_count / window_size_sec,
        "syn_rate": _sum(group, "syn_count") / window_size_sec,
        "rst_rate": _sum(group, "rst_count") / window_size_sec,
        "fin_rate": _sum(group, "fin_count") / window_size_sec,
        "untrusted_peer_packet_rate": _sum(group, "untrusted_peer_packet_count") / window_size_sec,
        "_dst_port_set": dst_ports,
        "_service_set": services,
        "_inbound_dst_port_set": inbound_dst_ports,
        "_inbound_service_set": inbound_services,
        "_access_dst_port_set": access_dst_ports,
        "_access_service_set": access_services,
    }
    for column in group_cols:
        row[column] = group[column].iloc[0]
    for column in ["source_file", "source_relative_path", "protected_station_ip"]:
        if column in group.columns:
            row[column] = _first_non_null(group[column])
    return row


def _union_sets(values: Any) -> set[Any]:
    merged: set[Any] = set()
    for value in values:
        if isinstance(value, set):
            merged.update(value)
    return merged


def _add_rolling_metrics(windows: Any, window_size_sec: float) -> Any:
    pd = __import__("pandas")
    if windows.empty:
        return windows
    windows = windows.sort_values(["scenario_run_id", "window_index", "sample_id"], na_position="last").reset_index(drop=True)
    rolling_text_prefixes = {
        "rolling_inbound_dst_ports",
        "rolling_inbound_access_dst_ports",
    }
    for rolling_sec in [5, 10, 30]:
        for prefix in [
            "rolling_packet_count",
            "rolling_byte_count",
            "rolling_flow_count",
            "rolling_unique_dst_ports",
            "rolling_unique_services",
            "rolling_inbound_packet_count",
            "rolling_inbound_flow_count",
            "rolling_inbound_unique_dst_ports",
            "rolling_inbound_unique_services",
            "rolling_inbound_dst_ports",
            "rolling_inbound_packet_rate",
            "rolling_inbound_flow_rate",
            "rolling_inbound_access_packet_count",
            "rolling_inbound_access_flow_count",
            "rolling_inbound_access_unique_dst_ports",
            "rolling_inbound_access_unique_services",
            "rolling_inbound_access_dst_ports",
            "rolling_inbound_access_packet_rate",
            "rolling_inbound_access_flow_rate",
            "rolling_packet_rate",
            "rolling_flow_rate",
            "rolling_syn_count",
            "rolling_rst_count",
            "rolling_fin_count",
            "rolling_syn_rate",
            "rolling_rst_rate",
            "rolling_fin_rate",
            "rolling_tcp_payload_bytes",
            "rolling_untrusted_peer_packet_count",
            "rolling_untrusted_peer_flow_count",
            "rolling_untrusted_peer_packet_rate",
        ]:
            windows[f"{prefix}_{rolling_sec}s"] = "" if prefix in rolling_text_prefixes else 0.0

    output_parts = []
    for _, scenario in windows.groupby("scenario_run_id", sort=False):
        scenario = scenario.sort_values(["window_index", "sample_id"], na_position="last").copy()
        indices = list(scenario.index)
        for position, index in enumerate(indices):
            current_window = int(scenario.at[index, "window_index"])
            for rolling_sec in [5, 10, 30]:
                width = int(max(1, round(rolling_sec / window_size_sec)))
                start_window = current_window - width + 1
                span = scenario[(scenario["window_index"].astype(int) >= start_window) & (scenario["window_index"].astype(int) <= current_window)]
                elapsed_windows = max(1, current_window - int(span["window_index"].astype(int).min()) + 1)
                effective_sec = max(window_size_sec, min(float(rolling_sec), elapsed_windows * window_size_sec))
                dst_ports = _union_sets(span["_dst_port_set"])
                services = _union_sets(span["_service_set"])
                inbound_ports = _union_sets(span["_inbound_dst_port_set"])
                inbound_services = _union_sets(span["_inbound_service_set"])
                access_ports = _union_sets(span["_access_dst_port_set"])
                access_services = _union_sets(span["_access_service_set"])
                packet_count = float(span["packet_count"].sum())
                byte_count = float(span["byte_count"].sum())
                flow_count = float(span["flow_count"].sum())
                inbound_packet_count = float(span["inbound_packet_count"].sum())
                inbound_flow_count = float(span["inbound_flow_count"].sum())
                access_packet_count = float(span["inbound_access_packet_count"].sum())
                access_flow_count = float(span["inbound_access_flow_count"].sum())
                syn_count = float(span["syn_count"].sum())
                rst_count = float(span["rst_count"].sum())
                fin_count = float(span["fin_count"].sum())
                untrusted_packet_count = float(span["untrusted_peer_packet_count"].sum())
                scenario.at[index, f"rolling_packet_count_{rolling_sec}s"] = packet_count
                scenario.at[index, f"rolling_byte_count_{rolling_sec}s"] = byte_count
                scenario.at[index, f"rolling_flow_count_{rolling_sec}s"] = flow_count
                scenario.at[index, f"rolling_unique_dst_ports_{rolling_sec}s"] = len(dst_ports)
                scenario.at[index, f"rolling_unique_services_{rolling_sec}s"] = len(services)
                scenario.at[index, f"rolling_inbound_packet_count_{rolling_sec}s"] = inbound_packet_count
                scenario.at[index, f"rolling_inbound_flow_count_{rolling_sec}s"] = inbound_flow_count
                scenario.at[index, f"rolling_inbound_unique_dst_ports_{rolling_sec}s"] = len(inbound_ports)
                scenario.at[index, f"rolling_inbound_unique_services_{rolling_sec}s"] = len(inbound_services)
                scenario.at[index, f"rolling_inbound_dst_ports_{rolling_sec}s"] = _port_list(inbound_ports)
                scenario.at[index, f"rolling_inbound_packet_rate_{rolling_sec}s"] = inbound_packet_count / effective_sec
                scenario.at[index, f"rolling_inbound_flow_rate_{rolling_sec}s"] = inbound_flow_count / effective_sec
                scenario.at[index, f"rolling_inbound_access_packet_count_{rolling_sec}s"] = access_packet_count
                scenario.at[index, f"rolling_inbound_access_flow_count_{rolling_sec}s"] = access_flow_count
                scenario.at[index, f"rolling_inbound_access_unique_dst_ports_{rolling_sec}s"] = len(access_ports)
                scenario.at[index, f"rolling_inbound_access_unique_services_{rolling_sec}s"] = len(access_services)
                scenario.at[index, f"rolling_inbound_access_dst_ports_{rolling_sec}s"] = _port_list(access_ports)
                scenario.at[index, f"rolling_inbound_access_packet_rate_{rolling_sec}s"] = access_packet_count / effective_sec
                scenario.at[index, f"rolling_inbound_access_flow_rate_{rolling_sec}s"] = access_flow_count / effective_sec
                scenario.at[index, f"rolling_packet_rate_{rolling_sec}s"] = packet_count / effective_sec
                scenario.at[index, f"rolling_flow_rate_{rolling_sec}s"] = flow_count / effective_sec
                scenario.at[index, f"rolling_syn_count_{rolling_sec}s"] = syn_count
                scenario.at[index, f"rolling_rst_count_{rolling_sec}s"] = rst_count
                scenario.at[index, f"rolling_fin_count_{rolling_sec}s"] = fin_count
                scenario.at[index, f"rolling_syn_rate_{rolling_sec}s"] = syn_count / effective_sec
                scenario.at[index, f"rolling_rst_rate_{rolling_sec}s"] = rst_count / effective_sec
                scenario.at[index, f"rolling_fin_rate_{rolling_sec}s"] = fin_count / effective_sec
                scenario.at[index, f"rolling_tcp_payload_bytes_{rolling_sec}s"] = float(span["tcp_payload_bytes"].sum())
                scenario.at[index, f"rolling_untrusted_peer_packet_count_{rolling_sec}s"] = untrusted_packet_count
                scenario.at[index, f"rolling_untrusted_peer_flow_count_{rolling_sec}s"] = float(span["untrusted_peer_flow_count"].sum())
                scenario.at[index, f"rolling_untrusted_peer_packet_rate_{rolling_sec}s"] = untrusted_packet_count / effective_sec
        output_parts.append(scenario)
    windows = pd.concat(output_parts, ignore_index=True, sort=False)
    return windows.drop(
        columns=[
            "_dst_port_set",
            "_service_set",
            "_inbound_dst_port_set",
            "_inbound_service_set",
            "_access_dst_port_set",
            "_access_service_set",
        ],
        errors="ignore",
    )


def window_network_frame(df: Any, window_size_sec: float):
    pd = __import__("pandas")
    df = _prepare_network_rows(df)
    if "timestamp" in df.columns and df["timestamp"].notna().any():
        df = df.copy()
        df["window_index"] = (pd.to_numeric(df["timestamp"], errors="coerce") // window_size_sec).fillna(0).astype(int)
    else:
        df = df.copy()
        df["window_index"] = df.groupby("scenario_run_id").cumcount()
    group_cols = ["scenario_run_id", "station_id", "window_index"]
    rows = []
    for _, group in df.groupby(group_cols, dropna=False, sort=False):
        rows.append(_aggregate_window(group, group_cols, window_size_sec))
    out = pd.DataFrame(rows)
    out["sample_id"] = out["scenario_run_id"].astype(str) + ":w" + out["window_index"].astype(str)
    out = _add_rolling_metrics(out, window_size_sec)
    out["modality"] = "network"
    out["event_type"] = "window"
    return out
