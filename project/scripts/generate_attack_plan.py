#!/usr/bin/env python3
import argparse
import json
import random
from pathlib import Path


RECON_ATTACKS = [
    "tcp-port-scan",
    "service-version-detection",
    "os-fingerprinting",
    "aggressive-scan",
    "syn-stealth-scan",
    "vulnerability-scan",
    "slowloris-scan",
]

DOS_ATTACKS = [
    "udp-flood",
    "icmp-flood",
    "pshack-flood",
    "icmp-fragmentation",
    "tcp-flood",
    "syn-flood",
    "synonymousIP-flood",
]

BENIGN_EVENTS = {
    "idle": ["normal-idle", "heartbeat", "benign-delay", "benign-jitter"],
    "charging": ["normal-charging", "normal-meter-values", "benign-delay", "benign-jitter"],
}


def parse_csv_sequence(value: str | None) -> list[str] | None:
    if value is None:
        return None
    items = [item.strip() for item in value.split(",") if item.strip()]
    return items or None


def attack_category(name: str) -> str:
    if name in RECON_ATTACKS:
        return "Recon"
    if name in DOS_ATTACKS:
        return "DoS"
    raise SystemExit(f"Unknown attack in forced sequence: {name}")


def bounded_duration(rng: random.Random, low: int, high: int, max_available: int) -> int:
    if max_available <= 1:
        return 1
    low = min(low, max_available)
    high = min(high, max_available)
    if low > high:
        low = high
    return rng.randint(low, high)


def make_plan(args: argparse.Namespace) -> dict:
    rng = random.Random(f"{args.seed}-{args.test_case_id}")
    if args.scenario_type == "random":
        scenario_mode = rng.choice(["idle", "charging"])
    else:
        scenario_mode = args.scenario_type

    forced_attacks = parse_csv_sequence(args.attack_sequence)
    forced_benign = parse_csv_sequence(args.benign_sequence)
    if forced_attacks is not None and len(forced_attacks) != args.attack_slots:
        raise SystemExit("--attack-sequence must contain exactly attack-slots items")
    if forced_benign is not None and len(forced_benign) != args.benign_slots:
        raise SystemExit("--benign-sequence must contain exactly benign-slots items")
    if forced_benign is not None:
        allowed = set(BENIGN_EVENTS[scenario_mode])
        unknown = [item for item in forced_benign if item not in allowed]
        if unknown:
            raise SystemExit(f"Benign sequence contains events outside {scenario_mode} mode: {unknown}")

    if forced_attacks is None:
        attack_indices = set(rng.sample(range(args.slots_per_scenario), args.attack_slots))
        ratio = rng.choice([(2, 3), (3, 2)])
        recon_count, dos_count = ratio
        selected_attacks = [
            {"attack_name": rng.choice(RECON_ATTACKS), "attack_category": "Recon"}
            for _ in range(recon_count)
        ] + [
            {"attack_name": rng.choice(DOS_ATTACKS), "attack_category": "DoS"}
            for _ in range(dos_count)
        ]
        rng.shuffle(selected_attacks)
    else:
        attack_indices = {index for index in range(args.slots_per_scenario) if index % 2 == 0}
        if len(attack_indices) != args.attack_slots:
            raise SystemExit("Forced coverage planning currently expects exactly five attack slots in ten slots")
        selected_attacks = [
            {"attack_name": name, "attack_category": attack_category(name)}
            for name in forced_attacks
        ]
        recon_count = sum(1 for item in selected_attacks if item["attack_category"] == "Recon")
        dos_count = sum(1 for item in selected_attacks if item["attack_category"] == "DoS")

    attack_iter = iter(selected_attacks)
    benign_iter = iter(forced_benign or [])
    slots = []
    attack_start_offset = min(args.attack_start_offset_sec, max(0, args.slot_length_sec - args.guard_interval_sec - 1))
    max_active = max(1, args.slot_length_sec - attack_start_offset - args.guard_interval_sec)

    for index in range(args.slots_per_scenario):
        slot = index + 1
        start_rel = index * args.slot_length_sec
        end_rel = start_rel + args.slot_length_sec
        if index in attack_indices:
            attack = next(attack_iter)
            name = attack["attack_name"]
            category = attack["attack_category"]
            if name == "slowloris-scan":
                duration = bounded_duration(rng, args.slowloris_min_sec, args.slowloris_max_sec, max_active)
            elif category == "Recon":
                duration = bounded_duration(rng, args.recon_min_sec, args.recon_max_sec, max_active)
            else:
                duration = bounded_duration(rng, args.dos_min_sec, args.dos_max_sec, max_active)
            active_start_rel = start_rel + attack_start_offset
            active_end_rel = active_start_rel + duration
            slots.append(
                {
                    "slot": slot,
                    "slot_type": "attack",
                    "event": name,
                    "attack_category": category,
                    "start_time_relative": start_rel,
                    "end_time_relative": end_rel,
                    "active_start_time_relative": active_start_rel,
                    "active_end_time_relative": active_end_rel,
                    "duration_sec": duration,
                    "guard_interval_sec": args.guard_interval_sec,
                    "target_ip": args.target_ip,
                    "target_port": args.target_port,
                    "scan_ports": args.scan_ports,
                    "packet_count": min(args.max_packet_count, max(1, int(duration * args.packet_rate_per_sec))),
                    "packet_interval_ms": args.packet_interval_ms,
                    "slowloris_connections": args.slowloris_connections,
                    "intensity": args.intensity,
                    "label_binary": "Attack",
                    "label_coarse": category,
                    "label_fine": name,
                    "evaluation_role": "EvaluateActiveWindow",
                }
            )
        else:
            event = next(benign_iter) if forced_benign is not None else rng.choice(BENIGN_EVENTS[scenario_mode])
            slots.append(
                {
                    "slot": slot,
                    "slot_type": "benign",
                    "event": event,
                    "attack_category": "",
                    "start_time_relative": start_rel,
                    "end_time_relative": end_rel,
                    "active_start_time_relative": "",
                    "active_end_time_relative": "",
                    "duration_sec": args.slot_length_sec,
                    "guard_interval_sec": 0,
                    "target_ip": args.target_ip,
                    "target_port": args.target_port,
                    "packet_count": 0,
                    "packet_interval_ms": 0,
                    "intensity": "",
                    "label_binary": "Benign",
                    "label_coarse": "Benign",
                    "label_fine": event,
                    "evaluation_role": "Evaluate",
                }
            )

    return {
        "seed": args.seed,
        "test_case_id": args.test_case_id,
        "scenario_id": args.scenario_id,
        "scenario_type": f"attack_{scenario_mode}",
        "scenario_mode": scenario_mode,
        "slots_per_scenario": args.slots_per_scenario,
        "benign_slots": args.benign_slots,
        "attack_slots": args.attack_slots,
        "slot_length_sec": args.slot_length_sec,
        "total_duration_sec": args.slots_per_scenario * args.slot_length_sec,
        "attack_start_offset_sec": attack_start_offset,
        "guard_interval_sec": args.guard_interval_sec,
        "recon_dos_ratio": [recon_count, dos_count],
        "target_ip": args.target_ip,
        "target_port": args.target_port,
        "scan_ports": args.scan_ports,
        "lab_subnet": args.lab_subnet,
        "execute_attacks": args.execute_attacks,
        "max_attack_duration_sec": args.max_attack_duration_sec,
        "max_packet_count": args.max_packet_count,
        "slowloris_connections": args.slowloris_connections,
        "slots": sorted(slots, key=lambda row: row["slot"]),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate a seed-based EVSE attack scenario plan.")
    parser.add_argument("--seed", required=True, type=int)
    parser.add_argument("--test-case-id", required=True)
    parser.add_argument("--scenario-id", required=True)
    parser.add_argument("--scenario-type", choices=["random", "idle", "charging"], default="random")
    parser.add_argument("--slots-per-scenario", type=int, default=10)
    parser.add_argument("--benign-slots", type=int, default=5)
    parser.add_argument("--attack-slots", type=int, default=5)
    parser.add_argument("--slot-length-sec", type=int, default=60)
    parser.add_argument("--attack-start-offset-sec", type=int, default=5)
    parser.add_argument("--guard-interval-sec", type=int, default=5)
    parser.add_argument("--recon-min-sec", type=int, default=20)
    parser.add_argument("--recon-max-sec", type=int, default=40)
    parser.add_argument("--dos-min-sec", type=int, default=10)
    parser.add_argument("--dos-max-sec", type=int, default=20)
    parser.add_argument("--slowloris-min-sec", type=int, default=45)
    parser.add_argument("--slowloris-max-sec", type=int, default=60)
    parser.add_argument("--target-ip", default="172.28.240.10")
    parser.add_argument("--target-port", type=int, default=9000)
    parser.add_argument("--scan-ports", default="22,53,80,443,8080,8443,9000,15118")
    parser.add_argument("--lab-subnet", default="172.28.240.0/24")
    parser.add_argument("--packet-rate-per-sec", type=int, default=10)
    parser.add_argument("--packet-interval-ms", type=int, default=100)
    parser.add_argument("--slowloris-connections", type=int, default=20)
    parser.add_argument("--intensity", default="low")
    parser.add_argument("--attack-sequence", help="Comma-separated forced attack list for coverage-balanced training runs.")
    parser.add_argument("--benign-sequence", help="Comma-separated forced benign event list for coverage-balanced training runs.")
    parser.add_argument("--max-attack-duration-sec", type=int, default=60)
    parser.add_argument("--max-packet-count", type=int, default=10000)
    parser.add_argument("--execute-attacks", action="store_true")
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    if args.slots_per_scenario != 10:
        print("warning: slots_per_scenario is not 10; study default is 10")
    if args.benign_slots != 5 or args.attack_slots != 5:
        raise SystemExit("This generator enforces exactly 5 benign and 5 attack slots")
    if args.benign_slots + args.attack_slots != args.slots_per_scenario:
        raise SystemExit("benign_slots + attack_slots must equal slots_per_scenario")

    plan = make_plan(args)
    path = Path(args.output)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(plan, ensure_ascii=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"scenario_id": plan["scenario_id"], "scenario_type": plan["scenario_type"], "scenario_mode": plan["scenario_mode"], "total_duration_sec": plan["total_duration_sec"]}, ensure_ascii=True))


if __name__ == "__main__":
    main()
