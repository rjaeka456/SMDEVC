from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path

os.environ.setdefault("MPLCONFIGDIR", str(Path("results/pruned_baselines/.mplconfig").resolve()))
os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")

from smdevc_project.baselines.pruned_optuna import (
    BaselineResult,
    run_cnn_lstm_optuna,
    run_random_forest_optuna,
    run_xgboost_optuna,
    write_pruned_outputs,
)


TRACK_DEFAULTS = {
    "seed1_10_network": ("dataset_prepared_flow_stats_cnnfix_seq10", "network_only"),
    "cicevse_network": ("dataset_prepared_generated_train_cicevse_network_test_flowaware", "network_only"),
    "host_kernel": ("dataset_prepared_host_kernel", "host_kernel"),
    "power_only": ("dataset_prepared_power_only_rerun_20260425", "power_only"),
}


def _track_dir(prepared_dir: Path, model: str, track: str) -> Path:
    return prepared_dir / model / track


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run Optuna HPO and pruning experiments for RF, XGBoost, and CNN-LSTM baselines."
    )
    parser.add_argument("--prepared-dir", default=None)
    parser.add_argument("--dataset-key", choices=sorted(TRACK_DEFAULTS), default="seed1_10_network")
    parser.add_argument("--track", default=None)
    parser.add_argument(
        "--models",
        nargs="+",
        default=[
            "random_forest_hpo",
            "random_forest_pruned",
            "random_forest_fs_pruned",
            "xgboost_hpo",
            "xgboost_pruned",
            "xgboost_fs_pruned",
            "cnn_lstm_hpo",
            "cnn_lstm_pruned",
            "cnn_lstm_fs_pruned",
        ],
    )
    parser.add_argument("--output-dir", default=None)
    parser.add_argument("--rf-trials", type=int, default=20)
    parser.add_argument("--xgb-trials", type=int, default=20)
    parser.add_argument("--cnn-trials", type=int, default=6)
    parser.add_argument("--cnn-epochs", type=int, default=8)
    parser.add_argument("--cnn-prune-finetune-epochs", type=int, default=2)
    parser.add_argument("--rf-fs-top-k", type=int, default=10)
    parser.add_argument("--xgb-fs-top-k", type=int, default=10)
    parser.add_argument("--cnn-fs-top-k", type=int, default=10)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--strict", action="store_true")
    args = parser.parse_args()

    default_prepared, default_track = TRACK_DEFAULTS[args.dataset_key]
    prepared_dir = Path(args.prepared_dir or default_prepared)
    track = args.track or default_track
    output_dir = Path(args.output_dir or f"results/pruned_baselines/{args.dataset_key}")
    output_dir.mkdir(parents=True, exist_ok=True)

    config = vars(args).copy()
    config.update({"prepared_dir": str(prepared_dir), "track": track, "output_dir": str(output_dir)})
    (output_dir / "experiment_config.json").write_text(json.dumps(config, ensure_ascii=True, indent=2) + "\n")

    results: list[BaselineResult] = []
    warnings: list[str] = []
    start_all = time.perf_counter()
    for model in args.models:
        try:
            if model == "random_forest_hpo":
                results.append(
                    run_random_forest_optuna(
                        _track_dir(prepared_dir, "random_forest", track),
                        output_dir,
                        n_trials=args.rf_trials,
                        seed=args.seed,
                        pruned=False,
                    )
                )
            elif model in {"random_forest_pruned", "random_forest_hpo_pruned"}:
                results.append(
                    run_random_forest_optuna(
                        _track_dir(prepared_dir, "random_forest", track),
                        output_dir,
                        n_trials=args.rf_trials,
                        seed=args.seed,
                        pruned=True,
                    )
                )
            elif model in {"random_forest_fs_pruned", "random_forest_hpo_fs_pruned"}:
                results.append(
                    run_random_forest_optuna(
                        _track_dir(prepared_dir, "random_forest", track),
                        output_dir,
                        n_trials=args.rf_trials,
                        seed=args.seed,
                        pruned=True,
                        feature_selection_top_k=args.rf_fs_top_k,
                    )
                )
            elif model == "xgboost_hpo":
                results.append(
                    run_xgboost_optuna(
                        _track_dir(prepared_dir, "xgboost", track),
                        output_dir,
                        n_trials=args.xgb_trials,
                        seed=args.seed,
                        pruned=False,
                    )
                )
            elif model in {"xgboost_pruned", "xgboost_hpo_pruned"}:
                results.append(
                    run_xgboost_optuna(
                        _track_dir(prepared_dir, "xgboost", track),
                        output_dir,
                        n_trials=args.xgb_trials,
                        seed=args.seed,
                        pruned=True,
                    )
                )
            elif model in {"xgboost_fs_pruned", "xgboost_hpo_fs_pruned"}:
                results.append(
                    run_xgboost_optuna(
                        _track_dir(prepared_dir, "xgboost", track),
                        output_dir,
                        n_trials=args.xgb_trials,
                        seed=args.seed,
                        pruned=True,
                        feature_selection_top_k=args.xgb_fs_top_k,
                    )
                )
            elif model == "cnn_lstm_hpo":
                results.append(
                    run_cnn_lstm_optuna(
                        _track_dir(prepared_dir, "cnn_lstm", track),
                        output_dir,
                        n_trials=args.cnn_trials,
                        seed=args.seed,
                        pruned=False,
                        epochs=args.cnn_epochs,
                        prune_finetune_epochs=args.cnn_prune_finetune_epochs,
                    )
                )
            elif model in {"cnn_lstm_pruned", "cnn_lstm_hpo_pruned"}:
                results.append(
                    run_cnn_lstm_optuna(
                        _track_dir(prepared_dir, "cnn_lstm", track),
                        output_dir,
                        n_trials=args.cnn_trials,
                        seed=args.seed,
                        pruned=True,
                        epochs=args.cnn_epochs,
                        prune_finetune_epochs=args.cnn_prune_finetune_epochs,
                    )
                )
            elif model in {"cnn_lstm_fs_pruned", "cnn_lstm_hpo_fs_pruned"}:
                results.append(
                    run_cnn_lstm_optuna(
                        _track_dir(prepared_dir, "cnn_lstm", track),
                        output_dir,
                        n_trials=args.cnn_trials,
                        seed=args.seed,
                        pruned=True,
                        epochs=args.cnn_epochs,
                        prune_finetune_epochs=args.cnn_prune_finetune_epochs,
                        feature_selection_top_k=args.cnn_fs_top_k,
                    )
                )
            else:
                warnings.append(f"Unsupported model: {model}")
        except Exception as exc:
            message = f"{model} failed: {type(exc).__name__}: {exc}"
            if args.strict:
                raise
            warnings.append(message)

    if results:
        write_pruned_outputs(results, output_dir)
    elapsed = time.perf_counter() - start_all
    (output_dir / "warnings.log").write_text("\n".join(warnings) + ("\n" if warnings else ""), encoding="utf-8")
    (output_dir / "run_summary.json").write_text(
        json.dumps(
            {
                "completed_methods": [result.method for result in results],
                "warnings": warnings,
                "elapsed_sec": elapsed,
            },
            ensure_ascii=True,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    print({"completed": [result.method for result in results], "warnings": warnings, "elapsed_sec": elapsed})


if __name__ == "__main__":
    main()
