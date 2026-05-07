from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class RuleThresholds:
    allowed_dst_ports: set[int] = field(default_factory=lambda: {80, 443, 9000, 15118})
    allowed_src_ports: set[int] = field(default_factory=set)
    allow_ephemeral_src_ports: bool = True
    ephemeral_port_min: int = 1024
    new_dst_port_threshold: int = 10
    new_service_threshold: int = 10
    connection_rate_threshold: float = 100.0
    packet_rate_threshold: float = 500.0
    flow_rate_threshold: float = 100.0
    request_rate_threshold: float = 100.0
    active_session_threshold: float = 1000.0
    cpu_usage_threshold: float = 95.0
    memory_usage_threshold: float = 95.0
    hpc_instruction_threshold: float = 1e9
    hpc_cache_miss_threshold: float = 1e8
    power_deviation_threshold: float = 3.0
    resource_deviation_threshold: float = 3.0
    power_spike_threshold: float = 1.0
    iso15118_response_timeout_sec: float = 2.0
    heartbeat_interval_sec: float = 30.0
    trusted_csms_ids: set[str] = field(default_factory=lambda: {"csms", "CSMS", "central-system", "trusted_csms"})


@dataclass
class ComplianceConfig:
    window_size_sec: float = 1.0
    epsilon: float = 1e-6
    min_compliance_windows: int = 5
    compliance_threshold: float = 0.85
    recovery_threshold: float = 0.95
    consecutive_abnormal_threshold: int = 3


@dataclass
class SMDEVCConfig:
    thresholds: RuleThresholds = field(default_factory=RuleThresholds)
    compliance: ComplianceConfig = field(default_factory=ComplianceConfig)
    enabled_rules: set[int] = field(default_factory=lambda: set(range(1, 13)))
