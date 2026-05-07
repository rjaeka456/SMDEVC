#!/usr/bin/env python3
import argparse
import json
import time
from datetime import datetime, timezone
from pathlib import Path
import os


def make_timestamp(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def main() -> None:
    parser = argparse.ArgumentParser(description="Write a scenario marker JSON file with epoch and ISO timestamps.")
    parser.add_argument("--path", required=True)
    parser.add_argument("--scenario-id", required=True)
    parser.add_argument("--scenario-type", required=True)
    parser.add_argument("--role", required=True)
    parser.add_argument("--delay", type=float, default=0.0)
    parser.add_argument("--wait-until-epoch", type=float, default=None)
    parser.add_argument("--timestamp-epoch", type=float, default=None)
    args = parser.parse_args()

    if args.wait_until_epoch is not None:
        # Sleep can return early under signal-heavy orchestration, so gate on the
        # target epoch in a short polling loop to avoid writing markers too soon.
        while True:
            remaining = args.wait_until_epoch - time.time()
            if remaining <= 0:
                break
            time.sleep(min(remaining, 0.25))
    elif args.delay > 0:
        time.sleep(args.delay)

    epoch = args.timestamp_epoch if args.timestamp_epoch is not None else time.time()
    payload = {
        "scenario_id": args.scenario_id,
        "scenario_type": args.scenario_type,
        "timestamp_epoch": epoch,
        "timestamp_iso": make_timestamp(epoch),
        "role": args.role,
    }
    path = Path(args.path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    tmp_path.write_text(json.dumps(payload, ensure_ascii=True) + "\n", encoding="utf-8")
    os.replace(tmp_path, path)
    print(f"{epoch:.6f}")


if __name__ == "__main__":
    main()
