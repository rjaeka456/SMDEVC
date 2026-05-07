#!/usr/bin/env python3
import argparse
import json
import subprocess
import time
from pathlib import Path


def wait_until(epoch: float) -> None:
    while True:
        remaining = epoch - time.time()
        if remaining <= 0:
            return
        time.sleep(min(remaining, 0.5))


def main() -> None:
    parser = argparse.ArgumentParser(description="Execute attack slots from a generated plan using docker compose exec.")
    parser.add_argument("--plan", required=True)
    parser.add_argument("--scenario-start-epoch", required=True, type=float)
    parser.add_argument("--compose-file", action="append", default=[])
    parser.add_argument("--execute-attacks", action="store_true")
    args = parser.parse_args()

    plan = json.loads(Path(args.plan).read_text(encoding="utf-8"))
    compose = ["docker", "compose"]
    for compose_file in args.compose_file:
        compose.extend(["-f", compose_file])

    for slot in sorted(plan["slots"], key=lambda row: row["slot"]):
        if slot["slot_type"] != "attack":
            continue
        wait_until(args.scenario_start_epoch + float(slot["active_start_time_relative"]))
        command = compose + [
            "exec",
            "-T",
            "attacker",
            "python3",
            "/app/attack_runner.py",
            "--attack-name",
            slot["event"],
            "--attack-category",
            slot["attack_category"],
            "--scenario-id",
            plan["scenario_id"],
            "--slot",
            str(slot["slot"]),
            "--seed",
            str(plan["seed"]),
            "--target-ip",
            str(slot["target_ip"]),
            "--target-port",
            str(slot["target_port"]),
            "--scan-ports",
            str(slot.get("scan_ports") or plan.get("scan_ports") or "22,53,80,443,8080,8443,9000,15118"),
            "--lab-subnet",
            plan["lab_subnet"],
            "--duration-sec",
            str(slot["duration_sec"]),
            "--packet-count",
            str(slot["packet_count"]),
            "--packet-interval-ms",
            str(slot["packet_interval_ms"]),
            "--slowloris-connections",
            str(slot.get("slowloris_connections") or plan.get("slowloris_connections") or 20),
            "--intensity",
            str(slot["intensity"]),
            "--max-duration-sec",
            str(plan["max_attack_duration_sec"]),
            "--max-packet-count",
            str(plan["max_packet_count"]),
        ]
        if args.execute_attacks:
            command.append("--execute")
        subprocess.run(command, check=True)


if __name__ == "__main__":
    main()
