from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from .config import SMDEVCConfig
from .events import Event, to_float


@dataclass(frozen=True)
class RuleSignal:
    rule_id: int
    applicable: bool
    satisfied: bool
    violation: bool
    reason: str
    timestamp: float | None

    def __post_init__(self) -> None:
        if not self.applicable and self.violation:
            raise ValueError("NotApplicable rule signals must not create violations")
        if self.applicable and self.violation == self.satisfied:
            raise ValueError("For applicable signals, violation must be not satisfied")


def signal(rule_id: int, applicable: bool, satisfied: bool, reason: str, event: Event) -> RuleSignal:
    if not applicable:
        return RuleSignal(rule_id, False, True, False, reason, event.timestamp)
    return RuleSignal(rule_id, True, satisfied, not satisfied, reason, event.timestamp)


def _text_contains(text: str | None, words: set[str]) -> bool:
    if not text:
        return False
    lower = text.lower()
    return any(word in lower for word in words)


def _direction(value: str | None) -> str:
    return (value or "").strip().lower()


def _raw_float(event: Event, name: str) -> float | None:
    return to_float(event.raw.get(name))


def _max_raw_float(event: Event, names: list[str]) -> float | None:
    values = [_raw_float(event, name) for name in names]
    present = [value for value in values if value is not None]
    return max(present) if present else None


def _raw_available(event: Event, name: str) -> bool:
    value = event.raw.get(name)
    if value is None:
        return False
    if isinstance(value, float) and value != value:
        return False
    return True


def _raw_port_list(event: Event, name: str) -> list[int]:
    value = event.raw.get(name)
    if value is None or value != value:
        return []
    cache = event.raw.setdefault("__smdevc_port_cache", {})
    if name in cache:
        return cache[name]
    ports: list[int] = []
    for item in str(value).split(","):
        item = item.strip()
        if not item:
            continue
        try:
            ports.append(int(float(item)))
        except ValueError:
            continue
    parsed = sorted(set(ports))
    cache[name] = parsed
    return parsed


class BehaviorRuleEngine:
    """Stateful evaluator for BR-1 through BR-12.

    Each rule returns a RuleSignal. In this implementation true always means
    a behavior-rule violation, never a satisfied rule.
    """

    def __init__(self, config: SMDEVCConfig | None = None) -> None:
        self.config = config or SMDEVCConfig()
        self.pending_iso_requests: dict[str, tuple[str, float]] = {}
        self.last_ocpp_activity_ts: dict[str, float] = {}
        self.trusted_ocpp_sessions: set[str] = set()

    def evaluate_all(self, event: Event) -> list[RuleSignal]:
        methods: list[Callable[[Event], RuleSignal]] = [
            self.br1_allowed_ports,
            self.br2_new_accesses,
            self.br3_downloads,
            self.br4_file_manipulation,
            self.br5_compute_power,
            self.br6_rate_limits,
            self.br7_resource_deviation,
            self.br8_iso_request_response,
            self.br9_iso_response_without_request,
            self.br10_auth_before_charging,
            self.br11_trusted_ocpp,
            self.br12_heartbeat,
        ]
        return [method(event) for index, method in enumerate(methods, start=1) if index in self.config.enabled_rules]

    def br1_allowed_ports(self, event: Event) -> RuleSignal:
        t = self.config.thresholds
        access_port_fields = [
            "inbound_access_dst_ports",
            "rolling_inbound_access_dst_ports_5s",
            "rolling_inbound_access_dst_ports_10s",
            "rolling_inbound_access_dst_ports_30s",
        ]
        access_count_fields = [
            "inbound_access_unique_dst_ports",
            "rolling_inbound_access_unique_dst_ports_5s",
            "rolling_inbound_access_unique_dst_ports_10s",
            "rolling_inbound_access_unique_dst_ports_30s",
        ]
        access_available = any(
            _raw_available(event, name) for name in access_port_fields + access_count_fields
        )
        applicable = access_available or (event.src_port is not None or event.dst_port is not None)
        if not applicable:
            return signal(1, False, True, "No port fields available", event)
        reasons = []
        if access_available:
            max_access_port_count = _max_raw_float(event, access_count_fields)
            if max_access_port_count is not None and max_access_port_count > len(t.allowed_dst_ports):
                reasons.append(
                    f"inbound access unique dst ports={max_access_port_count} exceeds allowed port set size {len(t.allowed_dst_ports)}"
                )
            else:
                access_fields = [_raw_port_list(event, name) for name in access_port_fields]
                access_ports = sorted({port for ports in access_fields for port in ports})
                disallowed = [port for port in access_ports if port not in t.allowed_dst_ports]
                if disallowed:
                    reasons.append(f"inbound access dst ports not allowed: {disallowed}")
        elif event.dst_port is not None and event.dst_port not in t.allowed_dst_ports:
            reasons.append(f"dst_port={event.dst_port} not allowed")
        if not access_available and event.src_port is not None and not t.allow_ephemeral_src_ports:
            if event.src_port not in t.allowed_src_ports:
                reasons.append(f"src_port={event.src_port} not allowed")
        elif not access_available and event.src_port is not None and event.src_port < t.ephemeral_port_min and event.src_port not in t.allowed_src_ports:
            reasons.append(f"privileged src_port={event.src_port} not allowed")
        return signal(1, True, not reasons, "; ".join(reasons) or "Ports comply with policy", event)

    def br2_new_accesses(self, event: Event) -> RuleSignal:
        t = self.config.thresholds
        access_dst_ports = [
            ("inbound_access_unique_dst_ports", _raw_float(event, "inbound_access_unique_dst_ports")),
            ("rolling_inbound_access_unique_dst_ports_5s", _raw_float(event, "rolling_inbound_access_unique_dst_ports_5s")),
            ("rolling_inbound_access_unique_dst_ports_10s", _raw_float(event, "rolling_inbound_access_unique_dst_ports_10s")),
            ("rolling_inbound_access_unique_dst_ports_30s", _raw_float(event, "rolling_inbound_access_unique_dst_ports_30s")),
        ]
        access_services = [
            ("inbound_access_unique_services", _raw_float(event, "inbound_access_unique_services")),
            ("rolling_inbound_access_unique_services_5s", _raw_float(event, "rolling_inbound_access_unique_services_5s")),
            ("rolling_inbound_access_unique_services_10s", _raw_float(event, "rolling_inbound_access_unique_services_10s")),
            ("rolling_inbound_access_unique_services_30s", _raw_float(event, "rolling_inbound_access_unique_services_30s")),
        ]
        inbound_dst_ports = [
            ("inbound_unique_dst_ports", _raw_float(event, "inbound_unique_dst_ports")),
            ("rolling_inbound_unique_dst_ports_5s", _raw_float(event, "rolling_inbound_unique_dst_ports_5s")),
            ("rolling_inbound_unique_dst_ports_10s", _raw_float(event, "rolling_inbound_unique_dst_ports_10s")),
            ("rolling_inbound_unique_dst_ports_30s", _raw_float(event, "rolling_inbound_unique_dst_ports_30s")),
        ]
        inbound_services = [
            ("inbound_unique_services", _raw_float(event, "inbound_unique_services")),
            ("rolling_inbound_unique_services_5s", _raw_float(event, "rolling_inbound_unique_services_5s")),
            ("rolling_inbound_unique_services_10s", _raw_float(event, "rolling_inbound_unique_services_10s")),
            ("rolling_inbound_unique_services_30s", _raw_float(event, "rolling_inbound_unique_services_30s")),
        ]
        fallback_dst_ports = [
            ("unique_dst_ports", event.unique_dst_ports),
            ("rolling_unique_dst_ports_5s", _raw_float(event, "rolling_unique_dst_ports_5s")),
            ("rolling_unique_dst_ports_10s", _raw_float(event, "rolling_unique_dst_ports_10s")),
            ("rolling_unique_dst_ports_30s", _raw_float(event, "rolling_unique_dst_ports_30s")),
        ]
        fallback_services = [
            ("unique_services", event.unique_services),
            ("rolling_unique_services_5s", _raw_float(event, "rolling_unique_services_5s")),
            ("rolling_unique_services_10s", _raw_float(event, "rolling_unique_services_10s")),
            ("rolling_unique_services_30s", _raw_float(event, "rolling_unique_services_30s")),
        ]
        access_available = any(value is not None for _, value in access_dst_ports + access_services)
        inbound_available = any(value is not None for _, value in inbound_dst_ports + inbound_services)
        if access_available:
            dst_port_fields = access_dst_ports
            service_fields = access_services
        elif inbound_available:
            dst_port_fields = inbound_dst_ports
            service_fields = inbound_services
        else:
            dst_port_fields = fallback_dst_ports
            service_fields = fallback_services
        candidates = [value for _, value in dst_port_fields + service_fields]
        if all(value is None for value in candidates):
            return signal(2, False, True, "No unique port/service count fields available", event)
        reasons = []
        for name, value in dst_port_fields:
            if value is not None and value > t.new_dst_port_threshold:
                reasons.append(f"{name}={value} exceeds {t.new_dst_port_threshold}")
        for name, value in service_fields:
            if value is not None and value > t.new_service_threshold:
                reasons.append(f"{name}={value} exceeds {t.new_service_threshold}")
        return signal(2, True, not reasons, "; ".join(reasons) or "New port/service accesses within threshold", event)

    def br3_downloads(self, event: Event) -> RuleSignal:
        download_related = event.download_flag is not None or _text_contains(event.operation, {"download", "wget", "curl"})
        if not download_related:
            return signal(3, False, True, "No download evidence fields available", event)
        download = event.download_flag if event.download_flag is not None else _text_contains(event.operation, {"download", "wget", "curl"})
        unauthorized = event.authorized is False or event.untrusted_download_source is True
        reasons = []
        if download and unauthorized:
            reasons.append("Unauthorized or untrusted download")
        return signal(3, True, not reasons, "; ".join(reasons) or "Download activity authorized or absent", event)

    def br4_file_manipulation(self, event: Event) -> RuleSignal:
        op_words = {"create", "delete", "modify", "move", "rename", "chmod", "chown", "encrypt", "decrypt"}
        related = any(
            value is not None
            for value in [
                event.file_operation_flag,
                event.permission_change_flag,
                event.crypto_operation_flag,
                event.suspicious_file_activity_proxy,
            ]
        ) or _text_contains(event.operation, op_words)
        if not related:
            return signal(4, False, True, "No file/permission/crypto fields available", event)
        unauthorized = event.authorized is False
        suspicious = event.suspicious_file_activity_proxy is True or event.charging_unrelated_crypto is True
        flagged = any(
            flag is True
            for flag in [event.file_operation_flag, event.permission_change_flag, event.crypto_operation_flag]
        ) or _text_contains(event.operation, op_words)
        violation = flagged and (unauthorized or suspicious)
        return signal(4, True, not violation, "Unauthorized file/permission/crypto operation" if violation else "Host file activity complies", event)

    def br5_compute_power(self, event: Event) -> RuleSignal:
        related = any(
            value is not None
            for value in [
                event.compute_operation_flag,
                event.suspicious_compute_flag,
                event.cpu_usage,
                event.power_deviation_score,
                event.resource_deviation_score,
            ]
        )
        if not related:
            return signal(5, False, True, "No compute/power correlation fields available", event)
        t = self.config.thresholds
        reasons = []
        if event.suspicious_compute_flag is True:
            reasons.append("suspicious compute activity")
        if event.compute_operation_flag is True and event.authorized is False:
            reasons.append("unauthorized compute operation")
        if event.cpu_usage is not None and event.cpu_usage > t.cpu_usage_threshold and event.authorized is False:
            reasons.append(f"unauthorized high cpu={event.cpu_usage}")
        if event.power_deviation_score is not None and event.power_deviation_score > t.power_deviation_threshold and event.suspicious_compute_flag is True:
            reasons.append("compute-power deviation")
        return signal(5, True, not reasons, "; ".join(reasons) or "Compute/power behavior within policy", event)

    def br6_rate_limits(self, event: Event) -> RuleSignal:
        t = self.config.thresholds
        inbound_available = any(
            _raw_available(event, name)
            for name in [
                "inbound_packet_rate",
                "inbound_flow_rate",
                "rolling_inbound_packet_rate_5s",
                "rolling_inbound_flow_rate_5s",
            ]
        )
        traffic_metrics = (
            {
                "inbound_packet_rate": (_raw_float(event, "inbound_packet_rate"), t.packet_rate_threshold),
                "inbound_flow_rate": (_raw_float(event, "inbound_flow_rate"), t.flow_rate_threshold),
                "rolling_inbound_packet_rate_5s": (_raw_float(event, "rolling_inbound_packet_rate_5s"), t.packet_rate_threshold),
                "rolling_inbound_packet_rate_10s": (_raw_float(event, "rolling_inbound_packet_rate_10s"), t.packet_rate_threshold),
                "rolling_inbound_packet_rate_30s": (_raw_float(event, "rolling_inbound_packet_rate_30s"), t.packet_rate_threshold),
                "rolling_inbound_flow_rate_5s": (_raw_float(event, "rolling_inbound_flow_rate_5s"), t.flow_rate_threshold),
                "rolling_inbound_flow_rate_10s": (_raw_float(event, "rolling_inbound_flow_rate_10s"), t.flow_rate_threshold),
                "rolling_inbound_flow_rate_30s": (_raw_float(event, "rolling_inbound_flow_rate_30s"), t.flow_rate_threshold),
            }
            if inbound_available
            else {
                "packet_rate": (event.packet_rate, t.packet_rate_threshold),
                "flow_rate": (event.flow_rate, t.flow_rate_threshold),
                "rolling_packet_rate_5s": (_raw_float(event, "rolling_packet_rate_5s"), t.packet_rate_threshold),
                "rolling_packet_rate_10s": (_raw_float(event, "rolling_packet_rate_10s"), t.packet_rate_threshold),
                "rolling_packet_rate_30s": (_raw_float(event, "rolling_packet_rate_30s"), t.packet_rate_threshold),
                "rolling_flow_rate_5s": (_raw_float(event, "rolling_flow_rate_5s"), t.flow_rate_threshold),
                "rolling_flow_rate_10s": (_raw_float(event, "rolling_flow_rate_10s"), t.flow_rate_threshold),
                "rolling_flow_rate_30s": (_raw_float(event, "rolling_flow_rate_30s"), t.flow_rate_threshold),
            }
        )
        metrics = {
            "connection_rate": (event.connection_rate, t.connection_rate_threshold),
            **traffic_metrics,
            "syn_rate": (_raw_float(event, "syn_rate"), t.request_rate_threshold),
            "rolling_syn_rate_5s": (_raw_float(event, "rolling_syn_rate_5s"), t.request_rate_threshold),
            "rolling_syn_rate_10s": (_raw_float(event, "rolling_syn_rate_10s"), t.request_rate_threshold),
            "rolling_syn_rate_30s": (_raw_float(event, "rolling_syn_rate_30s"), t.request_rate_threshold),
            "rst_rate": (_raw_float(event, "rst_rate"), t.request_rate_threshold),
            "rolling_rst_rate_5s": (_raw_float(event, "rolling_rst_rate_5s"), t.request_rate_threshold),
            "rolling_rst_rate_10s": (_raw_float(event, "rolling_rst_rate_10s"), t.request_rate_threshold),
            "rolling_rst_rate_30s": (_raw_float(event, "rolling_rst_rate_30s"), t.request_rate_threshold),
            "request_rate": (event.request_count, t.request_rate_threshold),
            "active_session_count": (
                _raw_float(event, "inbound_flow_count") if inbound_available else event.flow_count,
                t.active_session_threshold,
            ),
        }
        if all(value is None for value, _ in metrics.values()) and event.packet_count is None and event.flow_count is None:
            return signal(6, False, True, "No rate/count fields available", event)
        reasons = []
        for name, (value, threshold) in metrics.items():
            if value is not None and value > threshold:
                reasons.append(f"{name}={value} exceeds {threshold}")
        proto = (event.protocol or "").upper()
        packet_rate = _raw_float(event, "inbound_packet_rate") if inbound_available else event.packet_rate
        if proto in {"UDP", "17", "17.0", "ICMP", "ICMPV6", "1", "1.0", "58", "58.0"} and packet_rate is not None and packet_rate > t.packet_rate_threshold:
            reasons.append(f"{proto} packet_rate flood proxy")
        return signal(6, True, not reasons, "; ".join(reasons) or "Traffic rates within threshold", event)

    def br7_resource_deviation(self, event: Event) -> RuleSignal:
        t = self.config.thresholds
        fields = [
            event.cpu_usage,
            event.memory_usage,
            event.hpc_instruction_count,
            event.hpc_cache_miss_count,
            event.power_deviation_score,
            event.resource_deviation_score,
            event.power_spike_proxy,
            event.current_a,
            event.voltage_v,
        ]
        if all(value is None for value in fields):
            return signal(7, False, True, "No resource/power deviation fields available", event)
        reasons = []
        if event.cpu_usage is not None and event.cpu_usage > t.cpu_usage_threshold:
            reasons.append(f"cpu_usage={event.cpu_usage} exceeds {t.cpu_usage_threshold}")
        if event.memory_usage is not None and event.memory_usage > t.memory_usage_threshold:
            reasons.append(f"memory_usage={event.memory_usage} exceeds {t.memory_usage_threshold}")
        if event.hpc_instruction_count is not None and event.hpc_instruction_count > t.hpc_instruction_threshold:
            reasons.append("HPC instruction intensity outlier")
        if event.hpc_cache_miss_count is not None and event.hpc_cache_miss_count > t.hpc_cache_miss_threshold:
            reasons.append("HPC cache miss intensity outlier")
        if event.power_deviation_score is not None and event.power_deviation_score > t.power_deviation_threshold:
            reasons.append("power deviation")
        if event.resource_deviation_score is not None and event.resource_deviation_score > t.resource_deviation_threshold:
            reasons.append("resource deviation")
        if event.power_spike_proxy is True:
            reasons.append("power spike proxy")
        return signal(7, True, not reasons, "; ".join(reasons) or "Resource/power values within range", event)

    def br8_iso_request_response(self, event: Event) -> RuleSignal:
        if not event.iso15118_message_name or not event.iso15118_direction:
            return signal(8, False, True, "No ISO 15118 message-level fields available", event)
        session = event.effective_session_id
        now = event.timestamp or 0.0
        direction = _direction(event.iso15118_direction)
        message = event.iso15118_message_name
        if direction in {"request", "req", "in", "inbound", "received"}:
            self.pending_iso_requests[session] = (message, now)
            return signal(8, True, True, "ISO 15118 request is pending response", event)
        pending = self.pending_iso_requests.get(session)
        if pending is not None and now - pending[1] > self.config.thresholds.iso15118_response_timeout_sec:
            del self.pending_iso_requests[session]
            return signal(8, True, False, "ISO 15118 response missing or late", event)
        return signal(8, False, True, "No ISO 15118 request timeout to evaluate", event)

    def br9_iso_response_without_request(self, event: Event) -> RuleSignal:
        if not event.iso15118_message_name or not event.iso15118_direction:
            return signal(9, False, True, "No ISO 15118 response fields available", event)
        direction = _direction(event.iso15118_direction)
        if direction not in {"response", "resp", "out", "outbound", "sent"}:
            return signal(9, False, True, "ISO 15118 event is not a response", event)
        session = event.effective_session_id
        pending = self.pending_iso_requests.pop(session, None)
        return signal(9, True, pending is not None, "ISO 15118 response without preceding request" if pending is None else "ISO 15118 response has matching request", event)

    def br10_auth_before_charging(self, event: Event) -> RuleSignal:
        if event.charging_started is None and not _text_contains(event.event_type, {"charging_started", "start_charging"}):
            return signal(10, False, True, "No charging start/authentication fields available", event)
        charging_started = event.charging_started is True or _text_contains(event.event_type, {"charging_started", "start_charging"})
        violation = charging_started and event.authenticated is False
        return signal(10, True, not violation, "Charging started before authentication" if violation else "Charging/authentication order complies", event)

    def br11_trusted_ocpp(self, event: Event) -> RuleSignal:
        untrusted_peer_packets = _raw_float(event, "untrusted_peer_packet_count")
        untrusted_peer_flows = _raw_float(event, "untrusted_peer_flow_count")
        rolling_untrusted_peer_packets = max(
            [
                value
                for value in [
                    _raw_float(event, "rolling_untrusted_peer_packet_count_5s"),
                    _raw_float(event, "rolling_untrusted_peer_packet_count_10s"),
                    _raw_float(event, "rolling_untrusted_peer_packet_count_30s"),
                ]
                if value is not None
            ]
            or [0.0]
        )
        network_trust_fields_available = untrusted_peer_packets is not None or untrusted_peer_flows is not None
        if not any(
            [
                event.ocpp_message_name,
                event.ocpp_direction,
                event.csms_peer_id,
                event.tls_ok is not None,
                event.cert_ok is not None,
                network_trust_fields_available,
            ]
        ):
            return signal(11, False, True, "No OCPP trust fields available", event)
        session = event.effective_session_id
        reasons = []
        if untrusted_peer_packets is not None and untrusted_peer_packets > 0:
            reasons.append(f"untrusted_peer_packet_count={untrusted_peer_packets}")
        if untrusted_peer_flows is not None and untrusted_peer_flows > 0:
            reasons.append(f"untrusted_peer_flow_count={untrusted_peer_flows}")
        if rolling_untrusted_peer_packets > 0:
            reasons.append(f"rolling_untrusted_peer_packet_count={rolling_untrusted_peer_packets}")
        if event.csms_peer_id is not None and event.csms_peer_id not in self.config.thresholds.trusted_csms_ids:
            reasons.append(f"untrusted CSMS peer={event.csms_peer_id}")
        if event.tls_ok is False:
            reasons.append("TLS check failed")
        if event.cert_ok is False:
            reasons.append("certificate check failed")
        if event.trusted_registration is False:
            reasons.append("OCPP before trusted registration")
        if not reasons:
            self.trusted_ocpp_sessions.add(session)
        return signal(11, True, not reasons, "; ".join(reasons) or "OCPP peer trust checks pass", event)

    def br12_heartbeat(self, event: Event) -> RuleSignal:
        has_ocpp = any([event.ocpp_message_name, event.ocpp_direction, event.heartbeat_flag is not None])
        if not has_ocpp:
            return signal(12, False, True, "No OCPP heartbeat fields available", event)
        session = event.effective_session_id
        now = event.timestamp or 0.0
        heartbeat = event.heartbeat_flag is True or (event.ocpp_message_name or "").lower() == "heartbeat"
        previous = self.last_ocpp_activity_ts.get(session)
        violation = previous is not None and not heartbeat and now - previous > self.config.thresholds.heartbeat_interval_sec
        self.last_ocpp_activity_ts[session] = now
        return signal(12, True, not violation, "Heartbeat interval expired without Heartbeat or OCPP activity" if violation else "Heartbeat/OCPP activity within interval", event)
