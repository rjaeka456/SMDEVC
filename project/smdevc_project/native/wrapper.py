from __future__ import annotations

from ctypes import (
    CDLL,
    POINTER,
    Structure,
    byref,
    c_char_p,
    c_double,
    c_int,
    c_uint8,
    c_uint32,
    c_void_p,
)
import math
from pathlib import Path
import subprocess
from typing import Any

from smdevc_project.smdevc.config import ComplianceConfig, RuleThresholds, SMDEVCConfig


FIELD_NAMES = [
    "src_port",
    "dst_port",
    "unique_dst_ports",
    "unique_services",
    "rolling_unique_dst_ports_5s",
    "rolling_unique_dst_ports_10s",
    "rolling_unique_dst_ports_30s",
    "rolling_unique_services_5s",
    "rolling_unique_services_10s",
    "rolling_unique_services_30s",
    "inbound_unique_dst_ports",
    "inbound_unique_services",
    "rolling_inbound_unique_dst_ports_5s",
    "rolling_inbound_unique_dst_ports_10s",
    "rolling_inbound_unique_dst_ports_30s",
    "rolling_inbound_unique_services_5s",
    "rolling_inbound_unique_services_10s",
    "rolling_inbound_unique_services_30s",
    "inbound_access_unique_dst_ports",
    "inbound_access_unique_services",
    "rolling_inbound_access_unique_dst_ports_5s",
    "rolling_inbound_access_unique_dst_ports_10s",
    "rolling_inbound_access_unique_dst_ports_30s",
    "rolling_inbound_access_unique_services_5s",
    "rolling_inbound_access_unique_services_10s",
    "rolling_inbound_access_unique_services_30s",
    "connection_rate",
    "packet_rate",
    "flow_rate",
    "rolling_packet_rate_5s",
    "rolling_packet_rate_10s",
    "rolling_packet_rate_30s",
    "rolling_flow_rate_5s",
    "rolling_flow_rate_10s",
    "rolling_flow_rate_30s",
    "inbound_packet_rate",
    "inbound_flow_rate",
    "inbound_flow_count",
    "rolling_inbound_packet_rate_5s",
    "rolling_inbound_packet_rate_10s",
    "rolling_inbound_packet_rate_30s",
    "rolling_inbound_flow_rate_5s",
    "rolling_inbound_flow_rate_10s",
    "rolling_inbound_flow_rate_30s",
    "syn_rate",
    "rolling_syn_rate_5s",
    "rolling_syn_rate_10s",
    "rolling_syn_rate_30s",
    "rst_rate",
    "rolling_rst_rate_5s",
    "rolling_rst_rate_10s",
    "rolling_rst_rate_30s",
    "request_count",
    "flow_count",
    "packet_count",
    "cpu_usage",
    "memory_usage",
    "hpc_instruction_count",
    "hpc_cache_miss_count",
    "power_deviation_score",
    "resource_deviation_score",
    "current_a",
    "voltage_v",
    "untrusted_peer_packet_count",
    "untrusted_peer_flow_count",
    "rolling_untrusted_peer_packet_count_5s",
    "rolling_untrusted_peer_packet_count_10s",
    "rolling_untrusted_peer_packet_count_30s",
    "rolling_untrusted_peer_packet_rate_5s",
    "rolling_untrusted_peer_packet_rate_10s",
    "rolling_untrusted_peer_packet_rate_30s",
    "syscall_read_count",
    "syscall_write_count",
    "syscall_open_count",
    "syscall_close_count",
    "host_event_count",
    "power_w",
]

BOOL_FIELD_NAMES = [
    "authorized",
    "download_flag",
    "untrusted_download_source",
    "file_operation_flag",
    "permission_change_flag",
    "crypto_operation_flag",
    "charging_unrelated_crypto",
    "suspicious_file_activity_proxy",
    "compute_operation_flag",
    "suspicious_compute_flag",
    "power_spike_proxy",
    "charging_started",
    "authenticated",
]

PORT_LIST_FIELDS = [
    "inbound_access_dst_ports",
    "rolling_inbound_access_dst_ports_5s",
    "rolling_inbound_access_dst_ports_10s",
    "rolling_inbound_access_dst_ports_30s",
]

FIELD_INDEX = {name: index for index, name in enumerate(FIELD_NAMES)}
BOOL_INDEX = {name: index for index, name in enumerate(BOOL_FIELD_NAMES)}
NUM_FIELD_COUNT = len(FIELD_NAMES)
BOOL_FIELD_COUNT = len(BOOL_FIELD_NAMES)
PORT_LIST_COUNT = len(PORT_LIST_FIELDS)
MAX_ALLOWED_PORTS = 32


class NativeConfig(Structure):
    _fields_ = [
        ("enabled_rules_mask", c_uint32),
        ("allowed_dst_ports", c_int * MAX_ALLOWED_PORTS),
        ("allowed_dst_port_count", c_int),
        ("allowed_src_ports", c_int * MAX_ALLOWED_PORTS),
        ("allowed_src_port_count", c_int),
        ("allow_ephemeral_src_ports", c_int),
        ("ephemeral_port_min", c_int),
        ("new_dst_port_threshold", c_double),
        ("new_service_threshold", c_double),
        ("connection_rate_threshold", c_double),
        ("packet_rate_threshold", c_double),
        ("flow_rate_threshold", c_double),
        ("request_rate_threshold", c_double),
        ("active_session_threshold", c_double),
        ("cpu_usage_threshold", c_double),
        ("memory_usage_threshold", c_double),
        ("hpc_instruction_threshold", c_double),
        ("hpc_cache_miss_threshold", c_double),
        ("power_deviation_threshold", c_double),
        ("resource_deviation_threshold", c_double),
        ("window_size_sec", c_double),
        ("epsilon", c_double),
        ("min_compliance_windows", c_int),
        ("compliance_threshold", c_double),
        ("recovery_threshold", c_double),
        ("consecutive_abnormal_threshold", c_int),
    ]


class NativeEvent(Structure):
    _fields_ = [
        ("timestamp", c_double),
        ("has_timestamp", c_uint8),
        ("num", c_double * NUM_FIELD_COUNT),
        ("has_num", c_uint8 * NUM_FIELD_COUNT),
        ("bool_value", c_uint8 * BOOL_FIELD_COUNT),
        ("has_bool", c_uint8 * BOOL_FIELD_COUNT),
        ("protocol", c_char_p),
        ("has_protocol", c_uint8),
        ("operation", c_char_p),
        ("has_operation", c_uint8),
        ("event_type", c_char_p),
        ("has_event_type", c_uint8),
        ("port_lists", c_char_p * PORT_LIST_COUNT),
        ("has_port_list", c_uint8 * PORT_LIST_COUNT),
    ]


class NativeResult(Structure):
    _fields_ = [
        ("state", c_int),
        ("raw_abnormal", c_uint8),
        ("confirmed_attack", c_uint8),
        ("asi", c_uint32),
        ("violated_rules_mask", c_uint32),
        ("window_compliance", c_double),
        ("mean_compliance", c_double),
        ("beta_hat", c_double),
        ("has_beta_hat", c_uint8),
    ]


def _native_dir() -> Path:
    return Path(__file__).resolve().parent


def _library_path() -> Path:
    return _native_dir() / "libsmdevc_native.so"


def _build_library() -> Path:
    lib_path = _library_path()
    source_path = _native_dir() / "smdevc_native.c"
    header_path = _native_dir() / "smdevc_native.h"
    if lib_path.exists() and lib_path.stat().st_mtime >= max(source_path.stat().st_mtime, header_path.stat().st_mtime):
        return lib_path
    subprocess.run(["make", "-C", str(_native_dir())], check=True)
    return lib_path


def native_available() -> bool:
    try:
        _build_library()
        return True
    except Exception:
        return False


def _load_library() -> CDLL:
    lib = CDLL(str(_build_library()))
    lib.smdevc_default_config.argtypes = [POINTER(NativeConfig)]
    lib.smdevc_default_config.restype = None
    lib.smdevc_create.argtypes = [POINTER(NativeConfig)]
    lib.smdevc_create.restype = c_void_p
    lib.smdevc_reset.argtypes = [c_void_p]
    lib.smdevc_reset.restype = None
    lib.smdevc_free.argtypes = [c_void_p]
    lib.smdevc_free.restype = None
    lib.smdevc_predict.argtypes = [c_void_p, POINTER(NativeEvent), POINTER(NativeResult)]
    lib.smdevc_predict.restype = c_int
    return lib


def _is_missing(value: Any) -> bool:
    if value is None:
        return True
    if isinstance(value, float) and math.isnan(value):
        return True
    if isinstance(value, str) and not value.strip():
        return True
    return False


def _to_float(value: Any) -> float | None:
    if _is_missing(value):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if math.isnan(number):
        return None
    return number


def _to_bool(value: Any) -> bool | None:
    if _is_missing(value):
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


def _to_bytes(value: Any) -> bytes | None:
    if _is_missing(value):
        return None
    return str(value).encode("utf-8")


def _enabled_mask(rules: set[int]) -> int:
    value = 0
    for rule_id in rules:
        if 1 <= int(rule_id) <= 12:
            value |= 1 << (int(rule_id) - 1)
    return value


def _copy_ports(target: Any, ports: set[int]) -> int:
    ordered = sorted(int(port) for port in ports)
    for index, port in enumerate(ordered[:MAX_ALLOWED_PORTS]):
        target[index] = port
    return min(len(ordered), MAX_ALLOWED_PORTS)


def _native_config(config: SMDEVCConfig | None) -> NativeConfig:
    lib = _load_library()
    native = NativeConfig()
    lib.smdevc_default_config(byref(native))
    config = config or SMDEVCConfig()
    t: RuleThresholds = config.thresholds
    c: ComplianceConfig = config.compliance
    native.enabled_rules_mask = _enabled_mask(config.enabled_rules)
    native.allowed_dst_port_count = _copy_ports(native.allowed_dst_ports, t.allowed_dst_ports)
    native.allowed_src_port_count = _copy_ports(native.allowed_src_ports, t.allowed_src_ports)
    native.allow_ephemeral_src_ports = int(t.allow_ephemeral_src_ports)
    native.ephemeral_port_min = int(t.ephemeral_port_min)
    native.new_dst_port_threshold = float(t.new_dst_port_threshold)
    native.new_service_threshold = float(t.new_service_threshold)
    native.connection_rate_threshold = float(t.connection_rate_threshold)
    native.packet_rate_threshold = float(t.packet_rate_threshold)
    native.flow_rate_threshold = float(t.flow_rate_threshold)
    native.request_rate_threshold = float(t.request_rate_threshold)
    native.active_session_threshold = float(t.active_session_threshold)
    native.cpu_usage_threshold = float(t.cpu_usage_threshold)
    native.memory_usage_threshold = float(t.memory_usage_threshold)
    native.hpc_instruction_threshold = float(t.hpc_instruction_threshold)
    native.hpc_cache_miss_threshold = float(t.hpc_cache_miss_threshold)
    native.power_deviation_threshold = float(t.power_deviation_threshold)
    native.resource_deviation_threshold = float(t.resource_deviation_threshold)
    native.window_size_sec = float(c.window_size_sec)
    native.epsilon = float(c.epsilon)
    native.min_compliance_windows = int(c.min_compliance_windows)
    native.compliance_threshold = float(c.compliance_threshold)
    native.recovery_threshold = float(c.recovery_threshold)
    native.consecutive_abnormal_threshold = int(c.consecutive_abnormal_threshold)
    return native


class NativeDetectionResult:
    def __init__(self, result: NativeResult) -> None:
        self.state = result.state
        self.raw_abnormal = bool(result.raw_abnormal)
        self.confirmed_attack = bool(result.confirmed_attack)
        self.ASI = int(result.asi)
        self.violated_rules = [f"BR-{i}" for i in range(1, 13) if result.violated_rules_mask & (1 << (i - 1))]
        self.window_compliance = float(result.window_compliance)
        self.mean_compliance = float(result.mean_compliance)
        self.beta_hat = float(result.beta_hat) if result.has_beta_hat else None

    def to_row(self, y_true: int | None = None) -> dict[str, Any]:
        return {
            "y_true": "" if y_true is None else y_true,
            "y_pred": int(self.confirmed_attack),
            "raw_abnormal": int(self.raw_abnormal),
            "confirmed_attack": int(self.confirmed_attack),
            "ASI": self.ASI,
            "violated_rules": "|".join(self.violated_rules),
            "window_compliance": self.window_compliance,
            "mean_compliance": self.mean_compliance,
            "beta_hat": "" if self.beta_hat is None else self.beta_hat,
            "explanation": "native smdevc",
        }


class NativeSMDEVCDetector:
    def __init__(self, config: SMDEVCConfig | None = None) -> None:
        self._lib = _load_library()
        self._config = _native_config(config)
        self._ptr = self._lib.smdevc_create(byref(self._config))
        if not self._ptr:
            raise RuntimeError("failed to create native SMDEVC detector")

    def __del__(self) -> None:
        ptr = getattr(self, "_ptr", None)
        lib = getattr(self, "_lib", None)
        if ptr and lib:
            lib.smdevc_free(ptr)
            self._ptr = None

    def reset(self) -> None:
        self._lib.smdevc_reset(self._ptr)

    def _event_from_row(self, row: dict[str, Any]) -> tuple[NativeEvent, list[bytes]]:
        event = NativeEvent()
        keepalive: list[bytes] = []
        timestamp = _to_float(row.get("timestamp"))
        if timestamp is not None:
            event.timestamp = timestamp
            event.has_timestamp = 1
        for name, index in FIELD_INDEX.items():
            value = _to_float(row.get(name))
            if value is not None:
                event.num[index] = value
                event.has_num[index] = 1
        for name, index in BOOL_INDEX.items():
            value = _to_bool(row.get(name))
            if value is not None:
                event.bool_value[index] = 1 if value else 0
                event.has_bool[index] = 1
        for attr, column, present_attr in [
            ("protocol", "protocol", "has_protocol"),
            ("operation", "operation", "has_operation"),
            ("event_type", "event_type", "has_event_type"),
        ]:
            value = _to_bytes(row.get(column))
            if value is not None:
                keepalive.append(value)
                setattr(event, attr, keepalive[-1])
                setattr(event, present_attr, 1)
        for index, column in enumerate(PORT_LIST_FIELDS):
            value = _to_bytes(row.get(column))
            if value is not None:
                keepalive.append(value)
                event.port_lists[index] = keepalive[-1]
                event.has_port_list[index] = 1
        return event, keepalive

    def predict_row(self, row: dict[str, Any]) -> NativeDetectionResult:
        event, _keepalive = self._event_from_row(row)
        result = NativeResult()
        status = self._lib.smdevc_predict(self._ptr, byref(event), byref(result))
        if status != 0:
            raise RuntimeError(f"native SMDEVC prediction failed with status {status}")
        return NativeDetectionResult(result)
