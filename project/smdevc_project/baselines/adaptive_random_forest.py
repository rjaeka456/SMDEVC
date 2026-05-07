from __future__ import annotations

import inspect
from pathlib import Path
import pickle
import time
from typing import Any

from smdevc_project.evaluation.metrics import binary_metrics
from smdevc_project.baselines.thresholds import tune_threshold_for_f1
from smdevc_project.baselines.features import baseline_feature_frame


def _load_arf_class() -> tuple[Any, Any]:
    try:
        from river import drift, forest  # type: ignore

        return forest.ARFClassifier, drift
    except Exception:
        from river import drift  # type: ignore
        from river.ensemble import AdaptiveRandomForestClassifier  # type: ignore

        return AdaptiveRandomForestClassifier, drift


def _build_model() -> Any:
    arf_class, drift = _load_arf_class()
    params = inspect.signature(arf_class).parameters
    kwargs: dict[str, Any] = {}
    if "n_models" in params:
        kwargs["n_models"] = 10
    if "seed" in params:
        kwargs["seed"] = 42
    if "drift_detector" in params:
        kwargs["drift_detector"] = drift.ADWIN(delta=0.001)
    if "warning_detector" in params:
        kwargs["warning_detector"] = drift.ADWIN(delta=0.01)
    return arf_class(**kwargs)


def _features(train: Any, val: Any, test: Any) -> tuple[Any, Any, Any]:
    pd = __import__("pandas")
    X_train_raw = baseline_feature_frame(train)
    X_val_raw = baseline_feature_frame(val) if val is not None and not val.empty else pd.DataFrame()
    X_test_raw = baseline_feature_frame(test)
    combined_cols = list(dict.fromkeys(list(X_train_raw.columns) + list(X_val_raw.columns) + list(X_test_raw.columns)))
    X_train_raw = X_train_raw.reindex(columns=combined_cols)
    X_val_raw = X_val_raw.reindex(columns=combined_cols)
    X_test_raw = X_test_raw.reindex(columns=combined_cols)
    train_features = pd.get_dummies(X_train_raw, dummy_na=True)
    val_features = pd.get_dummies(X_val_raw, dummy_na=True) if not X_val_raw.empty else pd.DataFrame(columns=train_features.columns)
    test_features = pd.get_dummies(X_test_raw, dummy_na=True)
    val_features = val_features.reindex(columns=train_features.columns, fill_value=0)
    test_features = test_features.reindex(columns=train_features.columns, fill_value=0)
    train_features = train_features.apply(lambda series: pd.to_numeric(series, errors="coerce")).fillna(0.0)
    val_features = val_features.apply(lambda series: pd.to_numeric(series, errors="coerce")).fillna(0.0)
    test_features = test_features.apply(lambda series: pd.to_numeric(series, errors="coerce")).fillna(0.0)
    return train_features, val_features, test_features


def _scores(model: Any, frame: Any) -> list[float]:
    scores = []
    for _, row in frame.iterrows():
        proba = model.predict_proba_one(row.to_dict()) or {}
        scores.append(float(proba.get(1, proba.get(True, 0.0))))
    return scores


def _tune_threshold(y_true: Any, scores: list[float]) -> float:
    threshold, _ = tune_threshold_for_f1(y_true, scores)
    return threshold


def _save_artifact(model: Any, feature_columns: list[str], threshold: float, output_dir: Path) -> tuple[Path, int]:
    artifact_path = output_dir / "models" / "adaptive_random_forest.pkl"
    artifact_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "model": model,
        "feature_columns": feature_columns,
        "threshold": threshold,
        "model_name": "adaptive_random_forest",
    }
    with artifact_path.open("wb") as handle:
        pickle.dump(payload, handle, protocol=pickle.HIGHEST_PROTOCOL)
    return artifact_path, artifact_path.stat().st_size


def run_adaptive_random_forest(track_dir: Path, output_dir: Path) -> tuple[dict[str, object], float]:
    pd = __import__("pandas")
    train = pd.read_csv(track_dir / "train.csv")
    val_path = track_dir / "val.csv"
    val = pd.read_csv(val_path) if val_path.exists() else pd.DataFrame()
    test = pd.read_csv(track_dir / "test.csv")
    y_train = train["binary_label"].fillna(0).astype(int)
    y_val = val["binary_label"].fillna(0).astype(int) if not val.empty else []
    y_test = test["binary_label"].fillna(0).astype(int)
    X_train, X_val, X_test = _features(train, val, test)
    model = _build_model()

    start = time.perf_counter()
    for (_, row), label in zip(X_train.iterrows(), y_train):
        model.learn_one(row.to_dict(), int(label))
    train_time = time.perf_counter() - start
    val_scores = _scores(model, X_val) if not X_val.empty else []
    threshold = _tune_threshold(y_val, val_scores)
    artifact_path, artifact_size = _save_artifact(model, list(X_train.columns), threshold, output_dir)

    y_pred = []
    scores = []
    start = time.perf_counter()
    for _, row in X_test.iterrows():
        features = row.to_dict()
        proba = model.predict_proba_one(features) or {}
        score = float(proba.get(1, proba.get(True, 0.0)))
        y_pred.append(int(score >= threshold))
        scores.append(score)
    infer_time = (time.perf_counter() - start) / max(1, len(X_test))

    output_dir.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(
        {
            "sample_id": test.get("sample_id", pd.Series(range(len(test)))),
            "y_true": y_test,
            "y_pred": y_pred,
            "score": scores,
            "threshold": threshold,
        }
    ).to_csv(output_dir / "adaptive_random_forest_predictions.csv", index=False)
    metric_mask = test["window_role"].astype(str).eq("evaluate") if "window_role" in test.columns else pd.Series(True, index=test.index)
    metric_indices = metric_mask.to_numpy()
    metrics = binary_metrics(y_test[metric_mask], [value for value, keep in zip(y_pred, metric_indices) if keep])
    metrics["avg_inference_time_sec"] = infer_time
    metrics["training_time_sec"] = train_time
    metrics["threshold"] = threshold
    metrics["threshold_selection"] = "validation_max_f1"
    metrics["model_artifact_path"] = str(artifact_path)
    metrics["model_artifact_kb"] = artifact_size / 1024.0
    metrics["model_size_bytes"] = artifact_size
    metrics["model_size_kb"] = artifact_size / 1024.0
    return metrics, train_time
