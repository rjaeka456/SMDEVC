from __future__ import annotations

import argparse
import json
import os
import resource
import time
from pathlib import Path
from typing import Any

os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "2")
os.environ.setdefault("MPLCONFIGDIR", str(Path("results/pruned_baselines/.mplconfig").resolve()))

from smdevc_project.baselines.features import baseline_feature_frame


DATASET_DEFAULTS = {
    "seed1_10_network": ("dataset_prepared_flow_stats_cnnfix_seq10", "network_only"),
    "cicevse_network": ("dataset_prepared_generated_train_cicevse_network_test_flowaware", "network_only"),
    "host_kernel": ("dataset_prepared_host_kernel", "host_kernel"),
    "power_only": ("dataset_prepared_power_only_rerun_20260425", "power_only"),
}


def peak_rss_mb() -> float:
    # Linux ru_maxrss is kilobytes.
    return float(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss) / 1024.0


def size_kb(path: Path) -> float:
    return path.stat().st_size / 1024.0


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def bench_tabular(method: str, prepared_dir: Path, result_dir: Path, track: str) -> dict[str, Any]:
    pd = __import__("pandas")
    import joblib  # type: ignore

    if method == "random_forest_hpo_fs_pruned":
        track_dir = prepared_dir / "random_forest" / track
    elif method == "xgboost_hpo_fs_pruned":
        track_dir = prepared_dir / "xgboost" / track
    else:
        raise ValueError(f"Unsupported tabular method: {method}")

    model_path = result_dir / "models" / f"{method}.joblib"
    params = load_json(result_dir / "params" / f"{method}_params.json")
    selected = params.get("selected_feature_columns") or []
    test = pd.read_csv(track_dir / "test.csv")
    X_test = baseline_feature_frame(test)
    if selected:
        X_test = X_test[selected].copy()

    model = joblib.load(model_path)
    if len(X_test):
        model.predict_proba(X_test.iloc[:1])
    start = time.perf_counter()
    scores = model.predict_proba(X_test)[:, 1]
    elapsed = time.perf_counter() - start
    return {
        "method": method,
        "samples": int(len(X_test)),
        "avg_inference_time_sec": elapsed / max(1, len(X_test)),
        "total_inference_sec": elapsed,
        "model_artifact_kb": size_kb(model_path),
        "peak_rss_mb": peak_rss_mb(),
        "score_mean": float(scores.mean()) if len(scores) else 0.0,
    }


def bench_cnn(prepared_dir: Path, result_dir: Path, track: str) -> dict[str, Any]:
    np = __import__("numpy")
    import tensorflow as tf  # type: ignore

    method = "cnn_lstm_hpo_fs_pruned"
    track_dir = prepared_dir / "cnn_lstm" / track
    dense_model_path = result_dir / "models" / f"{method}.keras"
    sparse_path = result_dir / "models" / f"{method}_sparse_weights.npz"
    indices_path = result_dir / "feature_selection" / f"{method}_feature_indices.json"
    selected_indices = load_json(indices_path)
    X_test = np.load(track_dir / "X_test.npy")
    X_test = X_test[:, :, selected_indices]

    model = tf.keras.models.load_model(dense_model_path, compile=False)
    if len(X_test):
        model.predict(X_test[:1], verbose=0)
    start = time.perf_counter()
    scores = model.predict(X_test, verbose=0).reshape(-1)
    elapsed = time.perf_counter() - start
    artifact_kb = size_kb(sparse_path) if sparse_path.exists() else size_kb(dense_model_path)
    return {
        "method": method,
        "samples": int(len(X_test)),
        "avg_inference_time_sec": elapsed / max(1, len(X_test)),
        "total_inference_sec": elapsed,
        "model_artifact_kb": artifact_kb,
        "dense_keras_artifact_kb": size_kb(dense_model_path),
        "peak_rss_mb": peak_rss_mb(),
        "score_mean": float(scores.mean()) if len(scores) else 0.0,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--dataset-key",
        choices=sorted(DATASET_DEFAULTS),
        default="seed1_10_network",
    )
    parser.add_argument(
        "--prepared-dir",
        type=Path,
        default=None,
    )
    parser.add_argument("--track", default=None)
    parser.add_argument(
        "--result-dir",
        type=Path,
        default=Path("results/pruned_baselines/seed1_10_network_shap_pilot_f1_threshold"),
    )
    parser.add_argument(
        "--method",
        choices=["random_forest_hpo_fs_pruned", "xgboost_hpo_fs_pruned", "cnn_lstm_hpo_fs_pruned"],
        required=True,
    )
    parser.add_argument("--output-json", type=Path, required=True)
    args = parser.parse_args()

    default_prepared, default_track = DATASET_DEFAULTS[args.dataset_key]
    prepared_dir = args.prepared_dir or Path(default_prepared)
    track = args.track or default_track

    if args.method == "cnn_lstm_hpo_fs_pruned":
        row = bench_cnn(prepared_dir, args.result_dir, track)
    else:
        row = bench_tabular(args.method, prepared_dir, args.result_dir, track)
    row["dataset_key"] = args.dataset_key
    row["track"] = track
    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(json.dumps(row, ensure_ascii=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(row, ensure_ascii=True))


if __name__ == "__main__":
    main()
