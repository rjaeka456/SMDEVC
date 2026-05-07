from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import sys

from smdevc_project.data.prepare_seeded_external import prepare_cicevse_train_seeded_test
from smdevc_project.data.schema_discovery import DiscoveryOverrides
from smdevc_project.evaluation.compare import verify_same_test_groups
from smdevc_project.evaluation.metrics import write_metric_outputs
from smdevc_project.evaluation.reports import write_comparison_report
from smdevc_project.scripts.run_comparison import _attach_confusion_matrices, _read_metrics, _read_runtime_rows


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Reviewer-facing reproduction script: train RF/XGBoost/CNN-LSTM on all CICEVSE2024 "
            "Network Traffic CSVs, convert seeded pcaps to CSV windows, and compare against SMDEVC."
        )
    )
    parser.add_argument("--origin", default="/home/hoon/smdevc/dataset_origin")
    parser.add_argument("--runs-dir", default="runs")
    parser.add_argument("--prepared-dir", default="dataset_prepared_seeded_external")
    parser.add_argument("--results-dir", default="results/seeded_external_network_only")
    parser.add_argument("--seeds", nargs="+", type=int, default=[1, 2, 3])
    parser.add_argument("--window-size-sec", type=float, default=1.0)
    parser.add_argument("--sequence-length", type=int, default=30)
    parser.add_argument("--sequence-stride", type=int, default=1)
    parser.add_argument("--cnn-epochs", type=int, default=5)
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--strict-split-check", action="store_true")
    parser.add_argument("--skip-prepare", action="store_true")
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

    prepared_dir = Path(args.prepared_dir)
    results_dir = Path(args.results_dir)
    results_dir.mkdir(parents=True, exist_ok=True)

    if not args.skip_prepare:
        prepare_cicevse_train_seeded_test(
            origin=Path(args.origin).expanduser(),
            runs_dir=Path(args.runs_dir),
            output_dir=prepared_dir,
            seeds=args.seeds,
            overrides=DiscoveryOverrides.from_namespace(args),
            strict=args.strict,
            window_size_sec=args.window_size_sec,
            sequence_length=args.sequence_length,
            sequence_stride=args.sequence_stride,
            include_empty_pcap_windows=not args.no_empty_pcap_windows,
        )

    warnings = verify_same_test_groups(prepared_dir, "network_only", strict=args.strict_split_check)
    subprocess.run(
        [
            sys.executable,
            "-m",
            "smdevc_project.scripts.evaluate_smdevc",
            "--prepared-dir",
            str(prepared_dir),
            "--track",
            "network_only",
            "--output-dir",
            str(results_dir),
        ],
        check=True,
    )
    combined_metrics = _read_metrics(results_dir / "metrics_summary.csv", "smdevc")
    _attach_confusion_matrices(combined_metrics, results_dir / "confusion_matrices.json")
    runtime_rows = _read_runtime_rows(results_dir / "runtime_summary.csv")

    subprocess.run(
        [
            sys.executable,
            "-m",
            "smdevc_project.scripts.evaluate_baselines",
            "--prepared-dir",
            str(prepared_dir),
            "--track",
            "network_only",
            "--models",
            "random_forest",
            "xgboost",
            "cnn_lstm",
            "--cnn-epochs",
            str(args.cnn_epochs),
            "--output-dir",
            str(results_dir),
        ],
        check=True,
    )
    baseline_metrics = _read_metrics(results_dir / "metrics_summary.csv", "network_only")
    _attach_confusion_matrices(baseline_metrics, results_dir / "confusion_matrices.json")
    combined_metrics.update(baseline_metrics)
    runtime_rows.extend(_read_runtime_rows(results_dir / "runtime_summary.csv"))

    write_metric_outputs(combined_metrics, results_dir)
    write_comparison_report(combined_metrics, results_dir, "network_only_seeded_external")
    if runtime_rows:
        pd = __import__("pandas")
        pd.DataFrame(runtime_rows).drop_duplicates(subset=["method"], keep="last").to_csv(
            results_dir / "runtime_summary.csv", index=False
        )
    (results_dir / "comparison_warnings.log").write_text("\n".join(warnings) + ("\n" if warnings else ""))
    print({"methods": sorted(combined_metrics), "warnings": warnings, "prepared_dir": str(prepared_dir), "results_dir": str(results_dir)})


if __name__ == "__main__":
    main()

