from __future__ import annotations

import argparse
from pathlib import Path

from smdevc_project.data.prepare_coverage_balanced import (
    DEFAULT_TEST_SEEDS,
    DEFAULT_TRAIN_SCENARIOS,
    DEFAULT_VAL_SCENARIOS,
    prepare_coverage_balanced_pipeline,
)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Prepare coverage-balanced train/val data and seed1-10 held-out test data."
    )
    parser.add_argument("--runs-dir", default="runs")
    parser.add_argument("--output-dir", default="dataset_prepared_coverage_balanced")
    parser.add_argument("--train-scenarios", nargs="+", default=DEFAULT_TRAIN_SCENARIOS)
    parser.add_argument("--val-scenarios", nargs="+", default=DEFAULT_VAL_SCENARIOS)
    parser.add_argument("--test-seeds", nargs="+", type=int, default=DEFAULT_TEST_SEEDS)
    parser.add_argument("--window-size-sec", type=float, default=1.0)
    parser.add_argument("--sequence-length", type=int, default=10)
    parser.add_argument("--no-empty-pcap-windows", action="store_true")
    args = parser.parse_args()
    report = prepare_coverage_balanced_pipeline(
        runs_dir=Path(args.runs_dir),
        output_dir=Path(args.output_dir),
        train_scenarios=args.train_scenarios,
        val_scenarios=args.val_scenarios,
        test_seeds=args.test_seeds,
        window_size_sec=args.window_size_sec,
        sequence_length=args.sequence_length,
        include_empty_pcap_windows=not args.no_empty_pcap_windows,
    )
    print(report)


if __name__ == "__main__":
    main()
