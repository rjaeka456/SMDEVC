from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def _missing(value: Any) -> bool:
    if value is None:
        return True
    if isinstance(value, float) and value != value:
        return True
    if isinstance(value, str) and value.strip() == "":
        return True
    return False


def to_float(value: Any) -> float | None:
    if _missing(value):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def to_int(value: Any) -> int | None:
    number = to_float(value)
    if number is None:
        return None
    return int(number)


def to_bool(value: Any) -> bool | None:
    if _missing(value):
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in {"1", "true", "yes", "y", "t", "attack", "malicious", "abnormal"}:
        return True
    if text in {"0", "false", "no", "n", "f", "benign", "normal"}:
        return False
    return None


def to_str(value: Any) -> str | None:
    if _missing(value):
        return None
    return str(value)


def parse_timestamp(value: Any) -> float | None:
    if _missing(value):
        return None
    number = to_float(value)
    if number is not None:
        return number
    text = str(value).strip()
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


@dataclass
class Event:
    timestamp: float | None = None
    station_id: str | None = None
    session_id: str | None = None
    modality: str | None = None
    event_type: str | None = None
    sample_id: str | None = None
    scenario_run_id: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str | None = None
    service_name: str | None = None
    packet_count: float | None = None
    byte_count: float | None = None
    flow_count: float | None = None
    connection_attempt: bool | None = None
    request_count: float | None = None
    packet_rate: float | None = None
    byte_rate: float | None = None
    flow_rate: float | None = None
    connection_rate: float | None = None
    unique_dst_ports: float | None = None
    unique_services: float | None = None
    process_name: str | None = None
    operation: str | None = None
    file_path: str | None = None
    authorized: bool | None = None
    download_flag: bool | None = None
    untrusted_download_source: bool | None = None
    file_operation_flag: bool | None = None
    permission_change_flag: bool | None = None
    crypto_operation_flag: bool | None = None
    charging_unrelated_crypto: bool | None = None
    suspicious_file_activity_proxy: bool | None = None
    compute_operation_flag: bool | None = None
    suspicious_compute_flag: bool | None = None
    cpu_usage: float | None = None
    memory_usage: float | None = None
    hpc_instruction_count: float | None = None
    hpc_cache_miss_count: float | None = None
    syscall_read_count: float | None = None
    syscall_write_count: float | None = None
    syscall_open_count: float | None = None
    syscall_close_count: float | None = None
    host_event_count: float | None = None
    suspicious_host_activity_proxy: bool | None = None
    power_w: float | None = None
    aux_power_w: float | None = None
    current_a: float | None = None
    voltage_v: float | None = None
    power_mean: float | None = None
    power_max: float | None = None
    power_std: float | None = None
    power_deviation_score: float | None = None
    resource_deviation_score: float | None = None
    power_spike_proxy: bool | None = None
    iso15118_message_name: str | None = None
    iso15118_direction: str | None = None
    ocpp_message_name: str | None = None
    ocpp_direction: str | None = None
    csms_peer_id: str | None = None
    tls_ok: bool | None = None
    cert_ok: bool | None = None
    authenticated: bool | None = None
    trusted_registration: bool | None = None
    charging_started: bool | None = None
    heartbeat_flag: bool | None = None
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def effective_session_id(self) -> str:
        return self.session_id or self.station_id or "GLOBAL"

    @classmethod
    def from_mapping(cls, row: dict[str, Any], role_map: dict[str, str] | None = None) -> "Event":
        role_map = role_map or {}

        def get(field: str) -> Any:
            source = role_map.get(field, field)
            return row.get(source)

        return cls(
            timestamp=parse_timestamp(get("timestamp")),
            station_id=to_str(get("station_id")),
            session_id=to_str(get("session_id")),
            modality=to_str(get("modality")),
            event_type=to_str(get("event_type")),
            sample_id=to_str(get("sample_id")),
            scenario_run_id=to_str(get("scenario_run_id")),
            src_ip=to_str(get("src_ip")),
            dst_ip=to_str(get("dst_ip")),
            src_port=to_int(get("src_port")),
            dst_port=to_int(get("dst_port")),
            protocol=to_str(get("protocol")),
            service_name=to_str(get("service_name")),
            packet_count=to_float(get("packet_count")),
            byte_count=to_float(get("byte_count")),
            flow_count=to_float(get("flow_count")),
            connection_attempt=to_bool(get("connection_attempt")),
            request_count=to_float(get("request_count")),
            packet_rate=to_float(get("packet_rate")),
            byte_rate=to_float(get("byte_rate")),
            flow_rate=to_float(get("flow_rate")),
            connection_rate=to_float(get("connection_rate")),
            unique_dst_ports=to_float(get("unique_dst_ports")),
            unique_services=to_float(get("unique_services")),
            process_name=to_str(get("process_name")),
            operation=to_str(get("operation")),
            file_path=to_str(get("file_path")),
            authorized=to_bool(get("authorized")),
            download_flag=to_bool(get("download_flag")),
            untrusted_download_source=to_bool(get("untrusted_download_source")),
            file_operation_flag=to_bool(get("file_operation_flag")),
            permission_change_flag=to_bool(get("permission_change_flag")),
            crypto_operation_flag=to_bool(get("crypto_operation_flag")),
            charging_unrelated_crypto=to_bool(get("charging_unrelated_crypto")),
            suspicious_file_activity_proxy=to_bool(get("suspicious_file_activity_proxy")),
            compute_operation_flag=to_bool(get("compute_operation_flag")),
            suspicious_compute_flag=to_bool(get("suspicious_compute_flag")),
            cpu_usage=to_float(get("cpu_usage")),
            memory_usage=to_float(get("memory_usage")),
            hpc_instruction_count=to_float(get("hpc_instruction_count")),
            hpc_cache_miss_count=to_float(get("hpc_cache_miss_count")),
            syscall_read_count=to_float(get("syscall_read_count")),
            syscall_write_count=to_float(get("syscall_write_count")),
            syscall_open_count=to_float(get("syscall_open_count")),
            syscall_close_count=to_float(get("syscall_close_count")),
            host_event_count=to_float(get("host_event_count")),
            suspicious_host_activity_proxy=to_bool(get("suspicious_host_activity_proxy")),
            power_w=to_float(get("power_w")),
            aux_power_w=to_float(get("aux_power_w")),
            current_a=to_float(get("current_a")),
            voltage_v=to_float(get("voltage_v")),
            power_mean=to_float(get("power_mean")),
            power_max=to_float(get("power_max")),
            power_std=to_float(get("power_std")),
            power_deviation_score=to_float(get("power_deviation_score")),
            resource_deviation_score=to_float(get("resource_deviation_score")),
            power_spike_proxy=to_bool(get("power_spike_proxy")),
            iso15118_message_name=to_str(get("iso15118_message_name")),
            iso15118_direction=to_str(get("iso15118_direction")),
            ocpp_message_name=to_str(get("ocpp_message_name")),
            ocpp_direction=to_str(get("ocpp_direction")),
            csms_peer_id=to_str(get("csms_peer_id")),
            tls_ok=to_bool(get("tls_ok")),
            cert_ok=to_bool(get("cert_ok")),
            authenticated=to_bool(get("authenticated")),
            trusted_registration=to_bool(get("trusted_registration")),
            charging_started=to_bool(get("charging_started")),
            heartbeat_flag=to_bool(get("heartbeat_flag")),
            raw=row,
        )

    @classmethod
    def from_network_mapping(cls, row: dict[str, Any]) -> "Event":
        """Fast path for window-level network datasets.

        Host, power, and protocol-semantic fields intentionally remain absent;
        their behavior rules therefore return NotApplicable without creating
        violations.
        """
        return cls(
            timestamp=parse_timestamp(row.get("timestamp")),
            station_id=to_str(row.get("station_id")),
            session_id=to_str(row.get("session_id")),
            modality=to_str(row.get("modality")),
            event_type=to_str(row.get("event_type")),
            sample_id=to_str(row.get("sample_id")),
            scenario_run_id=to_str(row.get("scenario_run_id")),
            src_ip=to_str(row.get("src_ip")),
            dst_ip=to_str(row.get("dst_ip")),
            src_port=to_int(row.get("src_port")),
            dst_port=to_int(row.get("dst_port")),
            protocol=to_str(row.get("protocol")),
            service_name=to_str(row.get("service_name")),
            packet_count=to_float(row.get("packet_count")),
            byte_count=to_float(row.get("byte_count")),
            flow_count=to_float(row.get("flow_count")),
            connection_attempt=to_bool(row.get("connection_attempt")),
            request_count=to_float(row.get("request_count")),
            packet_rate=to_float(row.get("packet_rate")),
            byte_rate=to_float(row.get("byte_rate")),
            flow_rate=to_float(row.get("flow_rate")),
            connection_rate=to_float(row.get("connection_rate")),
            unique_dst_ports=to_float(row.get("unique_dst_ports")),
            unique_services=to_float(row.get("unique_services")),
            raw=row,
        )

    @staticmethod
    def now_timestamp() -> float:
        return datetime.now(tz=timezone.utc).timestamp()
