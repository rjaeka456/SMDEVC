from __future__ import annotations

import argparse
from pathlib import Path

from smdevc_project.data.prepare_generated_train_cicevse_network_test import (
    prepare_generated_train_cicevse_network_test,
)
from smdevc_project.data.schema_discovery import DiscoveryOverrides


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Prepare generated train/val data with CICEVSE2024 Network Traffic as the external test set."
    )
    parser.add_argument("--generated-prepared-dir", default="dataset_prepared_flow_stats_cnnfix_seq10")
    parser.add_argument("--origin", default="/home/hoon/smdevc/dataset_origin")
    parser.add_argument("--output-dir", default="dataset_prepared_generated_train_cicevse_network_test")
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--window-size-sec", type=float, default=1.0)
    parser.add_argument("--sequence-length", type=int, default=10)
    parser.add_argument("--network-timestamp-col", default="bidirectional_first_seen_ms")
    parser.add_argument("--network-src-port-col", default="src_port")
    parser.add_argument("--network-dst-port-col", default="dst_port")
    parser.add_argument("--network-protocol-col", default="protocol")
    parser.add_argument("--network-service-col", default="application_name")
    args = parser.parse_args()
    overrides = DiscoveryOverrides(
        network_timestamp_col=args.network_timestamp_col,
        network_src_port_col=args.network_src_port_col,
        network_dst_port_col=args.network_dst_port_col,
        network_protocol_col=args.network_protocol_col,
        network_service_col=args.network_service_col,
    )
    report = prepare_generated_train_cicevse_network_test(
        generated_prepared_dir=Path(args.generated_prepared_dir),
        origin=Path(args.origin),
        output_dir=Path(args.output_dir),
        overrides=overrides,
        strict=args.strict,
        window_size_sec=args.window_size_sec,
        sequence_length=args.sequence_length,
    )
    print(report)


if __name__ == "__main__":
    main()
