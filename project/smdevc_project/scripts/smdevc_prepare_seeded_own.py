from __future__ import annotations

import argparse
from pathlib import Path

from smdevc_project.data.prepare_seeded_own import (
    DEFAULT_TEST_SEEDS,
    DEFAULT_TRAIN_SEEDS,
    DEFAULT_VAL_SEEDS,
    prepare_seeded_own_pipeline,
)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Prepare the locally generated seeded EVSE pcap windows for seed-only SMDEVC comparison."
    )
    parser.add_argument("--runs-dir", default="runs")
    parser.add_argument("--output-dir", default="dataset_prepared_seeded_own")
    parser.add_argument("--train-seeds", nargs="+", type=int, default=DEFAULT_TRAIN_SEEDS)
    parser.add_argument("--val-seeds", nargs="+", type=int, default=DEFAULT_VAL_SEEDS)
    parser.add_argument("--test-seeds", nargs="+", type=int, default=DEFAULT_TEST_SEEDS)
    parser.add_argument("--window-size-sec", type=float, default=1.0)
    parser.add_argument("--sequence-length", type=int, default=30)
    parser.add_argument("--no-empty-pcap-windows", action="store_true")
    args = parser.parse_args()
    report = prepare_seeded_own_pipeline(
        runs_dir=Path(args.runs_dir),
        output_dir=Path(args.output_dir),
        train_seeds=args.train_seeds,
        val_seeds=args.val_seeds,
        test_seeds=args.test_seeds,
        window_size_sec=args.window_size_sec,
        sequence_length=args.sequence_length,
        include_empty_pcap_windows=not args.no_empty_pcap_windows,
    )
    print(report)


if __name__ == "__main__":
    main()
