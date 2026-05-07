from __future__ import annotations

import argparse
from pathlib import Path

from smdevc_project.data.prepare_cicevse2024 import prepare_dataset
from smdevc_project.data.schema_discovery import DiscoveryOverrides


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Discover and prepare CICEVSE2024 data for SMDEVC experiments.")
    parser.add_argument("--dataset-mode", choices=["origin"], default="origin")
    parser.add_argument("--origin", default="dataset_origin")
    parser.add_argument("--output-dir", default="dataset_prepared")
    parser.add_argument("--schema-only", action="store_true")
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--window-size-sec", type=float, default=1.0)
    parser.add_argument("--val-ratio", type=float, default=0.15)
    parser.add_argument("--test-ratio", type=float, default=0.20)
    parser.add_argument("--sequence-length", type=int, default=30)
    parser.add_argument("--sequence-stride", type=int, default=1)
    parser.add_argument("--network-timestamp-col")
    parser.add_argument("--network-start-time-col")
    parser.add_argument("--network-end-time-col")
    parser.add_argument("--network-label-col")
    parser.add_argument("--network-src-port-col")
    parser.add_argument("--network-dst-port-col")
    parser.add_argument("--network-protocol-col")
    parser.add_argument("--network-service-col")
    parser.add_argument("--host-timestamp-col")
    parser.add_argument("--host-label-col")
    parser.add_argument("--power-timestamp-col")
    parser.add_argument("--power-label-col")
    return parser


def main() -> None:
    args = build_parser().parse_args()
    overrides = DiscoveryOverrides.from_namespace(args)
    report = prepare_dataset(
        origin=Path(args.origin).expanduser(),
        output_dir=Path(args.output_dir),
        overrides=overrides,
        strict=args.strict,
        schema_only=args.schema_only,
        window_size_sec=args.window_size_sec,
        val_ratio=args.val_ratio,
        test_ratio=args.test_ratio,
        sequence_length=args.sequence_length,
        sequence_stride=args.sequence_stride,
    )
    print(report)


if __name__ == "__main__":
    main()

