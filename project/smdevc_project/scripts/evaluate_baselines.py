from __future__ import annotations

import argparse
from pathlib import Path

from smdevc_project.baselines.adaptive_random_forest import run_adaptive_random_forest
from smdevc_project.baselines.cnn_lstm import run_cnn_lstm
from smdevc_project.baselines.random_forest import run_random_forest
from smdevc_project.baselines.xgboost_model import run_xgboost
from smdevc_project.evaluation.metrics import write_metric_outputs


def main() -> None:
    parser = argparse.ArgumentParser(description="Train and evaluate ML/DL baselines on prepared CICEVSE2024 splits.")
    parser.add_argument("--prepared-dir", default="dataset_prepared")
    parser.add_argument("--track", choices=["network_only", "multimodal", "host_kernel", "power_only"], default="network_only")
    parser.add_argument("--models", nargs="+", default=["random_forest", "xgboost", "cnn_lstm"])
    parser.add_argument("--output-dir", default="results/baselines_network_only")
    parser.add_argument("--strict-deps", action="store_true")
    parser.add_argument("--cnn-epochs", type=int, default=5)
    args = parser.parse_args()
    pd = __import__("pandas")
    prepared_dir = Path(args.prepared_dir)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    metrics_by_method = {}
    runtime_rows = []
    warnings = []
    for model_name in args.models:
        try:
            if model_name == "random_forest":
                metrics, train_time = run_random_forest(prepared_dir / "random_forest" / args.track, output_dir)
            elif model_name == "xgboost":
                metrics, train_time = run_xgboost(prepared_dir / "xgboost" / args.track, output_dir)
            elif model_name == "cnn_lstm":
                metrics, train_time = run_cnn_lstm(prepared_dir / "cnn_lstm" / args.track, output_dir, epochs=args.cnn_epochs)
            elif model_name in {"adaptive_random_forest", "arf"}:
                metrics, train_time = run_adaptive_random_forest(
                    prepared_dir / "adaptive_random_forest" / args.track, output_dir
                )
                model_name = "adaptive_random_forest"
            else:
                warnings.append(f"Unsupported baseline model: {model_name}")
                continue
            metrics_by_method[model_name] = metrics
            runtime_rows.append(
                {
                    "method": model_name,
                    "avg_inference_time_sec": metrics.get("avg_inference_time_sec", 0.0),
                    "training_time_sec": train_time,
                }
            )
        except Exception as exc:
            message = f"{model_name} skipped/failed: {type(exc).__name__}: {exc}"
            if args.strict_deps:
                raise
            warnings.append(message)
    if metrics_by_method:
        write_metric_outputs(metrics_by_method, output_dir)
    pd.DataFrame(runtime_rows).to_csv(output_dir / "runtime_summary.csv", index=False)
    (output_dir / "baseline_warnings.log").write_text("\n".join(warnings) + ("\n" if warnings else ""))
    print({"metrics": sorted(metrics_by_method), "warnings": warnings})


if __name__ == "__main__":
    main()
