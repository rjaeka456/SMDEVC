from __future__ import annotations

import argparse
from pathlib import Path

from smdevc_project.data.prepare_seeded_external import prepare_cicevse_train_seeded_test
from smdevc_project.data.schema_discovery import DiscoveryOverrides


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Prepare CICEVSE2024 Network Traffic as training data and seeded pcaps as the external test set."
    )
    parser.add_argument("--origin", default="/home/hoon/smdevc/dataset_origin")
    parser.add_argument("--runs-dir", default="runs")
    parser.add_argument("--output-dir", default="dataset_prepared_seeded_external")
    parser.add_argument("--seeds", nargs="+", type=int, default=[1, 2, 3])
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--window-size-sec", type=float, default=1.0)
    parser.add_argument("--sequence-length", type=int, default=30)
    parser.add_argument("--sequence-stride", type=int, default=1)
    parser.add_argument("--no-empty-pcap-windows", action="store_true")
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
    args = parser.parse_args()
    report = prepare_cicevse_train_seeded_test(
        origin=Path(args.origin).expanduser(),
        runs_dir=Path(args.runs_dir),
        output_dir=Path(args.output_dir),
        seeds=args.seeds,
        overrides=DiscoveryOverrides.from_namespace(args),
        strict=args.strict,
        window_size_sec=args.window_size_sec,
        sequence_length=args.sequence_length,
        sequence_stride=args.sequence_stride,
        include_empty_pcap_windows=not args.no_empty_pcap_windows,
    )
    print(report)


if __name__ == "__main__":
    main()

