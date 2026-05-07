from __future__ import annotations

from pathlib import Path
import time

from smdevc_project.baselines.thresholds import tune_threshold_for_f1
from smdevc_project.baselines.features import baseline_feature_frame
from smdevc_project.evaluation.metrics import binary_metrics


def run_xgboost(track_dir: Path, output_dir: Path) -> tuple[dict[str, object], float]:
    pd = __import__("pandas")
    from sklearn.compose import ColumnTransformer  # type: ignore
    from sklearn.impute import SimpleImputer  # type: ignore
    from sklearn.pipeline import Pipeline  # type: ignore
    from sklearn.preprocessing import OneHotEncoder  # type: ignore
    from xgboost import XGBClassifier  # type: ignore

    train = pd.read_csv(track_dir / "train.csv")
    val = pd.read_csv(track_dir / "val.csv") if (track_dir / "val.csv").exists() else pd.DataFrame()
    test = pd.read_csv(track_dir / "test.csv")
    y_train = train["binary_label"].astype(int)
    y_val = val["binary_label"].astype(int) if not val.empty else None
    y_test = test["binary_label"].astype(int)
    X_train = baseline_feature_frame(train)
    X_val = baseline_feature_frame(val) if not val.empty else None
    X_test = baseline_feature_frame(test)
    numeric_cols = X_train.select_dtypes(include=["number", "bool"]).columns.tolist()
    categorical_cols = [column for column in X_train.columns if column not in numeric_cols]
    preprocessor = ColumnTransformer(
        transformers=[
            ("num", SimpleImputer(strategy="median"), numeric_cols),
            ("cat", Pipeline([("imputer", SimpleImputer(strategy="most_frequent")), ("onehot", OneHotEncoder(handle_unknown="ignore"))]), categorical_cols),
        ]
    )
    model = Pipeline(
        [
            ("preprocess", preprocessor),
            ("clf", XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.05, eval_metric="logloss", random_state=42)),
        ]
    )
    start = time.perf_counter()
    model.fit(X_train, y_train)
    train_time = time.perf_counter() - start
    threshold = 0.5
    val_metrics = {}
    if X_val is not None and y_val is not None and len(X_val):
        val_scores = model.predict_proba(X_val)[:, 1]
        threshold, val_metrics = tune_threshold_for_f1(y_val, val_scores)
    start = time.perf_counter()
    score = model.predict_proba(X_test)[:, 1]
    pred = (score >= threshold).astype(int)
    infer_time = (time.perf_counter() - start) / max(1, len(X_test))
    output_dir.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(
        {
            "sample_id": test.get("sample_id", pd.Series(range(len(test)))),
            "y_true": y_test,
            "y_pred": pred.astype(int),
            "score": score,
            "threshold": threshold,
        }
    ).to_csv(output_dir / "xgboost_predictions.csv", index=False)
    metric_mask = test["window_role"].astype(str).eq("evaluate") if "window_role" in test.columns else pd.Series(True, index=test.index)
    metrics = binary_metrics(y_test[metric_mask], pred[metric_mask.to_numpy()])
    metrics["avg_inference_time_sec"] = infer_time
    metrics["training_time_sec"] = train_time
    metrics["threshold"] = threshold
    metrics["threshold_selection"] = "validation_max_f1"
    if val_metrics:
        metrics["validation_recall"] = val_metrics.get("recall", 0.0)
        metrics["validation_f1_score"] = val_metrics.get("f1_score", 0.0)
    return metrics, train_time
