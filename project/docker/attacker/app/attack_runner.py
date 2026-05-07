#!/usr/bin/env python3
import argparse
import ipaddress
import json
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path


RECON_ATTACKS = {
    "tcp-port-scan",
    "service-version-detection",
    "os-fingerprinting",
    "aggressive-scan",
    "syn-stealth-scan",
    "vulnerability-scan",
    "slowloris-scan",
}

DOS_ATTACKS = {
    "udp-flood",
    "icmp-flood",
    "pshack-flood",
    "icmp-fragmentation",
    "tcp-flood",
    "syn-flood",
    "synonymousIP-flood",
}

DEFAULT_SCAN_PORTS = "22,53,80,443,8080,8443,9000,15118"


def utc_now() -> tuple[float, str]:
    epoch = time.time()
    iso = datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return epoch, iso


def validate_target(target_ip: str, lab_subnet: str) -> None:
    ip = ipaddress.ip_address(target_ip)
    network = ipaddress.ip_network(lab_subnet, strict=False)
    if ip not in network:
        raise ValueError(f"target_ip={target_ip} is outside lab_subnet={lab_subnet}")
    if ip.is_global:
        raise ValueError(f"target_ip={target_ip} is public/global; refusing")
    if ip.is_loopback or ip.is_multicast or ip.is_unspecified:
        raise ValueError(f"target_ip={target_ip} is not a normal lab host address")
    if ip == network.network_address or ip == network.broadcast_address:
        raise ValueError(f"target_ip={target_ip} is a network/broadcast address")


def validate_scan_ports(scan_ports: str, max_scan_ports: int) -> str:
    ports: list[int] = []
    for item in scan_ports.split(","):
        item = item.strip()
        if not item:
            continue
        try:
            port = int(item)
        except ValueError as exc:
            raise ValueError(f"scan_ports contains non-integer port: {item!r}") from exc
        if port < 1 or port > 65535:
            raise ValueError(f"scan_ports contains out-of-range port: {port}")
        ports.append(port)
    if not ports:
        raise ValueError("scan_ports must contain at least one port")
    unique_ports = sorted(set(ports))
    if len(unique_ports) > max_scan_ports:
        raise ValueError(f"scan_ports has {len(unique_ports)} ports, max_scan_ports={max_scan_ports}")
    return ",".join(str(port) for port in unique_ports)


def command_for(args: argparse.Namespace) -> list[str]:
    target = args.target_ip
    port = str(args.target_port)
    scan_ports = validate_scan_ports(args.scan_ports, args.max_scan_ports)
    duration = str(args.duration_sec)
    packet_count = str(args.packet_count)
    interval_us = str(max(1000, int(args.packet_interval_ms * 1000)))

    if args.attack_name == "tcp-port-scan":
        return ["timeout", duration, "nmap", "-Pn", "-n", "-p", scan_ports, target]
    if args.attack_name == "service-version-detection":
        return ["timeout", duration, "nmap", "-sV", "--version-light", "-Pn", "-n", "-p", scan_ports, target]
    if args.attack_name == "os-fingerprinting":
        return ["timeout", duration, "nmap", "-O", "--osscan-limit", "-Pn", "-n", target]
    if args.attack_name == "aggressive-scan":
        return ["timeout", duration, "nmap", "-A", "-T2", "-Pn", "-n", "-p", scan_ports, target]
    if args.attack_name == "syn-stealth-scan":
        return ["timeout", duration, "nmap", "-sS", "-Pn", "-n", "-p", scan_ports, target]
    if args.attack_name == "vulnerability-scan":
        return ["timeout", duration, "nmap", "-sV", "--script", "vuln", "--script-timeout", f"{duration}s", "-Pn", "-n", "-p", port, target]
    if args.attack_name == "slowloris-scan":
        return ["timeout", duration, "hping3", "-S", "-p", port, "-c", packet_count, "-i", f"u{interval_us}", target]
    if args.attack_name == "udp-flood":
        return ["timeout", duration, "hping3", "--udp", "-p", port, "-c", packet_count, "-i", f"u{interval_us}", target]
    if args.attack_name == "icmp-flood":
        return ["timeout", duration, "hping3", "--icmp", "-c", packet_count, "-i", f"u{interval_us}", target]
    if args.attack_name == "pshack-flood":
        return ["timeout", duration, "hping3", "-PA", "-p", port, "-c", packet_count, "-i", f"u{interval_us}", target]
    if args.attack_name == "icmp-fragmentation":
        return ["timeout", duration, "hping3", "--icmp", "-f", "-c", packet_count, "-i", f"u{interval_us}", target]
    if args.attack_name == "tcp-flood":
        return ["timeout", duration, "hping3", "-p", port, "-c", packet_count, "-i", f"u{interval_us}", target]
    if args.attack_name == "syn-flood":
        return ["timeout", duration, "hping3", "-S", "-p", port, "-c", packet_count, "-i", f"u{interval_us}", target]
    if args.attack_name == "synonymousIP-flood":
        return ["timeout", duration, "hping3", "-S", "--spoof", args.spoof_ip, "-p", port, "-c", packet_count, "-i", f"u{interval_us}", target]
    raise ValueError(f"Unsupported attack_name={args.attack_name}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run one bounded lab-only attack from the attacker container.")
    parser.add_argument("--attack-name", required=True)
    parser.add_argument("--attack-category", required=True, choices=["Recon", "DoS"])
    parser.add_argument("--scenario-id", required=True)
    parser.add_argument("--slot", required=True, type=int)
    parser.add_argument("--seed", required=True, type=int)
    parser.add_argument("--target-ip", required=True)
    parser.add_argument("--target-port", type=int, default=9000)
    parser.add_argument("--scan-ports", default=DEFAULT_SCAN_PORTS)
    parser.add_argument("--max-scan-ports", type=int, default=32)
    parser.add_argument("--lab-subnet", required=True)
    parser.add_argument("--duration-sec", required=True, type=int)
    parser.add_argument("--packet-count", type=int, default=100)
    parser.add_argument("--packet-interval-ms", type=int, default=100)
    parser.add_argument("--slowloris-connections", type=int, default=20)
    parser.add_argument("--max-slowloris-connections", type=int, default=64)
    parser.add_argument("--intensity", default="low")
    parser.add_argument("--max-duration-sec", type=int, default=60)
    parser.add_argument("--max-packet-count", type=int, default=10000)
    parser.add_argument("--spoof-ip", default="172.28.240.99")
    parser.add_argument("--log-dir", default="/logs/attacker")
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args()

    if args.attack_name in RECON_ATTACKS and args.attack_category != "Recon":
        raise ValueError(f"{args.attack_name} must use category Recon")
    if args.attack_name in DOS_ATTACKS and args.attack_category != "DoS":
        raise ValueError(f"{args.attack_name} must use category DoS")
    if args.attack_name not in RECON_ATTACKS | DOS_ATTACKS:
        raise ValueError(f"Unsupported attack_name={args.attack_name}")
    validate_target(args.target_ip, args.lab_subnet)
    if args.duration_sec <= 0 or args.duration_sec > args.max_duration_sec:
        raise ValueError(f"duration_sec={args.duration_sec} exceeds max_duration_sec={args.max_duration_sec}")
    if args.packet_count <= 0 or args.packet_count > args.max_packet_count:
        raise ValueError(f"packet_count={args.packet_count} exceeds max_packet_count={args.max_packet_count}")
    if args.slowloris_connections <= 0 or args.slowloris_connections > args.max_slowloris_connections:
        raise ValueError(
            f"slowloris_connections={args.slowloris_connections} exceeds max_slowloris_connections={args.max_slowloris_connections}"
        )

    log_dir = Path(args.log_dir)
    log_dir.mkdir(parents=True, exist_ok=True)
    stdout_path = log_dir / f"{args.scenario_id}_slot{args.slot:02d}_{args.attack_name}.stdout.log"
    stderr_path = log_dir / f"{args.scenario_id}_slot{args.slot:02d}_{args.attack_name}.stderr.log"
    result_path = log_dir / "attack_results.jsonl"
    command = command_for(args)

    start_epoch, start_iso = utc_now()
    return_code = 0
    success = True
    safety_status = "dry_run"
    if args.execute:
        safety_status = "executed_lab_only"
        completed = subprocess.run(
            command,
            text=True,
            capture_output=True,
            timeout=args.duration_sec + 10,
            check=False,
        )
        stdout_path.write_text(completed.stdout, encoding="utf-8", errors="ignore")
        stderr_path.write_text(completed.stderr, encoding="utf-8", errors="ignore")
        return_code = completed.returncode
        success = return_code in {0, 124}
    else:
        stdout_path.write_text("dry-run: command not executed\n", encoding="utf-8")
        stderr_path.write_text("", encoding="utf-8")
        time.sleep(min(args.duration_sec, 1))

    end_epoch, end_iso = utc_now()
    record = {
        "timestamp_epoch": start_epoch,
        "timestamp_iso": start_iso,
        "end_time_epoch": end_epoch,
        "end_time_iso": end_iso,
        "seed": args.seed,
        "scenario_id": args.scenario_id,
        "slot": args.slot,
        "attack_name": args.attack_name,
        "attack_category": args.attack_category,
        "target_ip": args.target_ip,
        "target_port": args.target_port,
        "scan_ports": validate_scan_ports(args.scan_ports, args.max_scan_ports),
        "lab_subnet": args.lab_subnet,
        "duration_sec": args.duration_sec,
        "packet_count": args.packet_count,
        "packet_interval_ms": args.packet_interval_ms,
        "slowloris_connections": args.slowloris_connections,
        "intensity": args.intensity,
        "command": command,
        "return_code": return_code,
        "stdout_path": str(stdout_path),
        "stderr_path": str(stderr_path),
        "dry_run": not args.execute,
        "success": success,
        "safety_status": safety_status,
    }
    with result_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=True) + "\n")
    print(json.dumps(record, ensure_ascii=True))


if __name__ == "__main__":
    main()
