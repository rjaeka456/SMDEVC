from __future__ import annotations

import argparse
from pathlib import Path

from smdevc_project.data.prepare_power_consumption import prepare_power_consumption_dataset


def main() -> None:
    parser = argparse.ArgumentParser(description="Prepare the CICEVSE2024 Power Consumption track.")
    parser.add_argument("--origin", default="/home/hoon/smdevc/dataset_origin")
    parser.add_argument("--output-dir", default="dataset_prepared_power_only")
    parser.add_argument("--val-ratio", type=float, default=0.15)
    parser.add_argument("--test-ratio", type=float, default=0.20)
    parser.add_argument("--group-size", type=int, default=600)
    parser.add_argument("--sequence-length", type=int, default=10)
    parser.add_argument("--split-seed", type=int, default=42)
    args = parser.parse_args()
    report = prepare_power_consumption_dataset(
        origin=Path(args.origin),
        output_dir=Path(args.output_dir),
        val_ratio=args.val_ratio,
        test_ratio=args.test_ratio,
        group_size=args.group_size,
        sequence_length=args.sequence_length,
        split_seed=args.split_seed,
    )
    print(report)


if __name__ == "__main__":
    main()
