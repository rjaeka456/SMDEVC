from __future__ import annotations

import json
import math
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from smdevc_project.baselines.features import baseline_feature_frame
from smdevc_project.baselines.thresholds import tune_threshold_for_f1
from smdevc_project.evaluation.metrics import binary_metrics


@dataclass(frozen=True)
class BaselineResult:
    method: str
    metrics: dict[str, Any]
    training_time_sec: float
    hpo_time_sec: float
    model_path: Path | None
    prediction_path: Path
    params: dict[str, Any]


def _import_optuna() -> Any:
    try:
        return __import__("optuna")
    except ImportError as exc:  # pragma: no cover - dependency guard
        raise RuntimeError(
            "Optuna is required for pruned baseline experiments. "
            "Install it in the active venv, e.g. `.venv-smdevc/bin/pip install optuna`."
        ) from exc


def _import_shap_optional() -> Any | None:
    try:
        return __import__("shap")
    except Exception:
        return None


def _mean_abs_shap_importance(values: Any) -> Any:
    np = __import__("numpy")
    if isinstance(values, list):
        values = values[-1]
    arr = np.asarray(values)
    if arr.ndim == 3:
        if arr.shape[-1] == 2:
            arr = arr[:, :, 1]
        elif arr.shape[0] == 2:
            arr = arr[1]
    if arr.ndim > 2:
        axes = tuple(range(arr.ndim - 1))
        return np.abs(arr).mean(axis=axes)
    return np.abs(arr).mean(axis=0)


def _read_tabular_track(track_dir: Path) -> tuple[Any, Any, Any, Any, Any, Any, Any, Any, Any]:
    pd = __import__("pandas")
    train = pd.read_csv(track_dir / "train.csv")
    val = pd.read_csv(track_dir / "val.csv") if (track_dir / "val.csv").exists() else pd.DataFrame()
    test = pd.read_csv(track_dir / "test.csv")
    y_train = train["binary_label"].astype(int)
    y_val = val["binary_label"].astype(int) if not val.empty else None
    y_test = test["binary_label"].astype(int)
    X_train = baseline_feature_frame(train)
    X_val = baseline_feature_frame(val) if not val.empty else None
    X_test = baseline_feature_frame(test)
    metric_mask = (
        test["window_role"].astype(str).eq("evaluate") if "window_role" in test.columns else pd.Series(True, index=test.index)
    )
    return train, val, test, X_train, y_train, X_val, y_val, X_test, y_test, metric_mask


def _tabular_preprocessor(X_train: Any, *, scale_numeric: bool) -> Any:
    from sklearn.compose import ColumnTransformer  # type: ignore
    from sklearn.impute import SimpleImputer  # type: ignore
    from sklearn.pipeline import Pipeline  # type: ignore
    from sklearn.preprocessing import OneHotEncoder, StandardScaler  # type: ignore

    numeric_cols = X_train.select_dtypes(include=["number", "bool"]).columns.tolist()
    categorical_cols = [column for column in X_train.columns if column not in numeric_cols]
    num_steps: list[tuple[str, Any]] = [("imputer", SimpleImputer(strategy="median"))]
    if scale_numeric:
        num_steps.append(("scaler", StandardScaler()))
    return ColumnTransformer(
        transformers=[
            ("num", Pipeline(num_steps), numeric_cols),
            (
                "cat",
                Pipeline(
                    [
                        ("imputer", SimpleImputer(strategy="most_frequent")),
                        ("onehot", OneHotEncoder(handle_unknown="ignore")),
                    ]
                ),
                categorical_cols,
            ),
        ]
    )


def _map_transformed_feature_to_original(transformed_name: str, original_columns: list[str]) -> str:
    name = str(transformed_name)
    if "__" in name:
        name = name.split("__", 1)[1]
    if name in original_columns:
        return name
    for column in sorted(original_columns, key=len, reverse=True):
        if name == column or name.startswith(f"{column}_"):
            return column
    return name


def _select_tabular_features(
    X_train: Any,
    y_train: Any,
    *,
    model_kind: str,
    top_k: int | None,
    seed: int,
) -> tuple[Any, list[str], dict[str, float], str]:
    """Select original input columns using train-only model importance.

    The pruning paper uses SHAP/feature importance to keep the most influential
    features. This project keeps the dependency footprint smaller by using the
    tree model's native feature importance as a deterministic fallback. The
    selected columns are original preprocessed input columns, not one-hot output
    columns, so the downstream pipeline remains unchanged.
    """
    pd = __import__("pandas")
    if top_k is None or top_k <= 0 or top_k >= len(X_train.columns):
        return X_train, list(X_train.columns), {}, "none"

    from sklearn.ensemble import RandomForestClassifier  # type: ignore
    from sklearn.pipeline import Pipeline  # type: ignore

    preprocessor = _tabular_preprocessor(X_train, scale_numeric=False)
    if model_kind == "xgboost":
        from xgboost import XGBClassifier  # type: ignore

        positives = max(1, int(y_train.sum()))
        negatives = max(1, int(len(y_train) - y_train.sum()))
        estimator: Any = XGBClassifier(
            n_estimators=120,
            max_depth=3,
            learning_rate=0.08,
            subsample=0.85,
            colsample_bytree=0.85,
            gamma=1.0,
            min_child_weight=2,
            reg_alpha=1.0,
            reg_lambda=3.0,
            scale_pos_weight=negatives / positives,
            eval_metric="logloss",
            random_state=seed,
            n_jobs=1,
        )
    else:
        estimator = RandomForestClassifier(
            n_estimators=120,
            max_depth=10,
            min_samples_leaf=2,
            class_weight="balanced",
            random_state=seed,
            n_jobs=-1,
        )

    selector = Pipeline([("preprocess", preprocessor), ("clf", estimator)])
    selector.fit(X_train, y_train)
    importances = None
    method = "model_importance"
    shap = _import_shap_optional()
    if shap is not None:
        try:
            sample_size = min(500, len(X_train))
            sample = X_train.sample(n=sample_size, random_state=seed) if hasattr(X_train, "sample") else X_train[:sample_size]
            transformed = selector.named_steps["preprocess"].transform(sample)
            if hasattr(transformed, "toarray"):
                transformed = transformed.toarray()
            explainer = shap.TreeExplainer(selector.named_steps["clf"])
            shap_values = explainer.shap_values(transformed)
            importances = _mean_abs_shap_importance(shap_values)
            method = "shap_tree"
        except Exception:
            importances = None
    if importances is None:
        importances = getattr(selector.named_steps["clf"], "feature_importances_", None)
    if importances is None:
        return X_train.iloc[:, :top_k], list(X_train.columns[:top_k]), {}, "first_k_fallback"

    try:
        transformed_names = selector.named_steps["preprocess"].get_feature_names_out()
    except Exception:
        transformed_names = [str(i) for i in range(len(importances))]
    original_columns = list(X_train.columns)
    scores = {column: 0.0 for column in original_columns}
    for transformed, importance in zip(transformed_names, importances):
        original = _map_transformed_feature_to_original(str(transformed), original_columns)
        if original in scores:
            scores[original] += float(importance)
    if not any(scores.values()):
        numeric = X_train.select_dtypes(include=["number", "bool"]).copy()
        for column in numeric.columns:
            series = pd.to_numeric(numeric[column], errors="coerce")
            scores[column] = float(abs(series.corr(y_train)) if series.notna().any() else 0.0)
    selected = sorted(scores, key=lambda column: (-scores.get(column, 0.0), original_columns.index(column)))[:top_k]
    return X_train[selected].copy(), selected, {column: float(scores.get(column, 0.0)) for column in selected}, method


def _predict_scores(model: Any, X: Any) -> Any:
    np = __import__("numpy")
    if hasattr(model, "predict_proba"):
        scores = model.predict_proba(X)[:, 1]
    else:
        scores = model.predict(X)
    return np.asarray(scores).reshape(-1)


def _score_validation(y_val: Any, scores: Any) -> tuple[float, dict[str, Any], float]:
    threshold, metrics = tune_threshold_for_f1(y_val, scores)
    objective = float(metrics.get("f1_score", 0.0))
    return objective, metrics, threshold


def _size_bytes(path: Path | None) -> int:
    return int(path.stat().st_size) if path is not None and path.exists() else 0


def _save_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=True, indent=2, default=str) + "\n", encoding="utf-8")


def _write_tabular_predictions(
    output_dir: Path,
    method: str,
    test: Any,
    y_test: Any,
    scores: Any,
    threshold: float,
) -> Path:
    pd = __import__("pandas")
    pred = (scores >= threshold).astype(int)
    path = output_dir / "predictions" / f"{method}_predictions.csv"
    path.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(
        {
            "sample_id": test.get("sample_id", pd.Series(range(len(test)))),
            "y_true": y_test,
            "y_pred": pred.astype(int),
            "score": scores,
            "threshold": threshold,
        }
    ).to_csv(path, index=False)
    return path


def _finalize_tabular_result(
    *,
    method: str,
    model: Any,
    test: Any,
    X_test: Any,
    y_test: Any,
    metric_mask: Any,
    threshold: float,
    output_dir: Path,
    model_path: Path | None,
    train_time: float,
    hpo_time: float,
    params: dict[str, Any],
    extra_metrics: dict[str, Any] | None = None,
) -> BaselineResult:
    np = __import__("numpy")
    import joblib  # type: ignore

    output_dir.mkdir(parents=True, exist_ok=True)
    if model_path is not None:
        model_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(model, model_path)
    start = time.perf_counter()
    scores = _predict_scores(model, X_test)
    infer_time = (time.perf_counter() - start) / max(1, len(X_test))
    pred = (scores >= threshold).astype(int)
    metric_indices = metric_mask.to_numpy() if hasattr(metric_mask, "to_numpy") else np.asarray(metric_mask)
    metrics = binary_metrics(y_test[metric_indices], pred[metric_indices])
    metrics.update(
        {
            "avg_inference_time_sec": infer_time,
            "training_time_sec": train_time,
            "hpo_time_sec": hpo_time,
            "threshold": threshold,
            "threshold_selection": "validation_max_f1",
            "model_size_bytes": _size_bytes(model_path),
            "model_size_kb": _size_bytes(model_path) / 1024.0,
        }
    )
    if extra_metrics:
        metrics.update(extra_metrics)
    prediction_path = _write_tabular_predictions(output_dir, method, test, y_test, scores, threshold)
    _save_json(output_dir / "params" / f"{method}_params.json", params)
    return BaselineResult(method, metrics, train_time, hpo_time, model_path, prediction_path, params)


def _rf_extra_metrics(pipeline: Any) -> dict[str, Any]:
    clf = pipeline.named_steps["clf"]
    estimators = list(getattr(clf, "estimators_", []))
    total_nodes = int(sum(tree.tree_.node_count for tree in estimators)) if estimators else 0
    leaves = int(sum(tree.tree_.n_leaves for tree in estimators)) if estimators else 0
    max_depth = int(max((tree.tree_.max_depth for tree in estimators), default=0))
    return {
        "n_estimators": len(estimators),
        "total_tree_nodes": total_nodes,
        "total_tree_leaves": leaves,
        "max_observed_tree_depth": max_depth,
    }


def run_random_forest_optuna(
    track_dir: Path,
    output_dir: Path,
    *,
    n_trials: int = 20,
    seed: int = 42,
    pruned: bool = False,
    feature_selection_top_k: int | None = None,
) -> BaselineResult:
    optuna = _import_optuna()
    from sklearn.ensemble import RandomForestClassifier  # type: ignore
    from sklearn.pipeline import Pipeline  # type: ignore

    _, _, test, X_train, y_train, X_val, y_val, X_test, y_test, metric_mask = _read_tabular_track(track_dir)
    if X_val is None or y_val is None or len(X_val) == 0:
        raise ValueError("Random Forest Optuna requires a validation split")

    selected_features: list[str] | None = None
    selected_scores: dict[str, float] = {}
    selection_method = "none"
    if feature_selection_top_k:
        X_train, selected_features, selected_scores, selection_method = _select_tabular_features(
            X_train,
            y_train,
            model_kind="random_forest",
            top_k=feature_selection_top_k,
            seed=seed,
        )
        X_val = X_val[selected_features].copy()
        X_test = X_test[selected_features].copy()

    preprocessor = _tabular_preprocessor(X_train, scale_numeric=True)

    def suggest_params(trial: Any) -> dict[str, Any]:
        if pruned:
            max_depth = trial.suggest_int("max_depth", 2, 18)
            return {
                "n_estimators": trial.suggest_int("n_estimators", 20, 180, step=20),
                "max_depth": max_depth,
                "max_leaf_nodes": trial.suggest_int("max_leaf_nodes", 8, 256, log=True),
                "min_samples_split": trial.suggest_int("min_samples_split", 2, 50),
                "min_samples_leaf": trial.suggest_int("min_samples_leaf", 1, 30),
                "max_features": trial.suggest_categorical("max_features", ["sqrt", "log2", 0.5, 0.75]),
                "ccp_alpha": trial.suggest_float("ccp_alpha", 1e-7, 1e-2, log=True),
                "class_weight": "balanced",
                "random_state": seed,
                "n_jobs": -1,
            }
        return {
            "n_estimators": trial.suggest_int("n_estimators", 80, 400, step=40),
            "max_depth": trial.suggest_categorical("max_depth", [None, 6, 10, 16, 24, 32]),
            "max_leaf_nodes": None,
            "min_samples_split": trial.suggest_int("min_samples_split", 2, 30),
            "min_samples_leaf": trial.suggest_int("min_samples_leaf", 1, 12),
            "max_features": trial.suggest_categorical("max_features", ["sqrt", "log2", 0.5, 0.75, None]),
            "ccp_alpha": 0.0,
            "class_weight": "balanced",
            "random_state": seed,
            "n_jobs": -1,
        }

    def objective(trial: Any) -> float:
        params = suggest_params(trial)
        model = Pipeline([("preprocess", preprocessor), ("clf", RandomForestClassifier(**params))])
        model.fit(X_train, y_train)
        scores = _predict_scores(model, X_val)
        score, metrics, _ = _score_validation(y_val, scores)
        extra_penalty = 0.0
        if pruned:
            info = _rf_extra_metrics(model)
            extra_penalty = 0.002 * math.log1p(float(info["total_tree_nodes"]) / 1000.0)
        objective_value = score - extra_penalty
        trial.set_user_attr("validation_f1", metrics.get("f1_score", 0.0))
        trial.set_user_attr("validation_recall", metrics.get("recall", 0.0))
        trial.report(objective_value, step=0)
        if trial.should_prune():
            raise optuna.TrialPruned()
        return objective_value

    study_name = "random_forest_fs_pruned" if pruned and selected_features else "random_forest_pruned" if pruned else "random_forest_hpo"
    study_path = output_dir / "optuna_studies" / f"{study_name}.db"
    study_path.parent.mkdir(parents=True, exist_ok=True)
    study = optuna.create_study(
        direction="maximize",
        study_name=study_name,
        storage=f"sqlite:///{study_path}",
        load_if_exists=True,
        sampler=optuna.samplers.TPESampler(seed=seed),
        pruner=optuna.pruners.MedianPruner(n_warmup_steps=0),
    )
    hpo_start = time.perf_counter()
    study.optimize(objective, n_trials=n_trials, show_progress_bar=False)
    hpo_time = time.perf_counter() - hpo_start

    best_params = suggest_params(study.best_trial)
    final_model = Pipeline([("preprocess", preprocessor), ("clf", RandomForestClassifier(**best_params))])
    start = time.perf_counter()
    final_model.fit(X_train, y_train)
    train_time = time.perf_counter() - start
    val_scores = _predict_scores(final_model, X_val)
    _, val_metrics, threshold = _score_validation(y_val, val_scores)
    method = "random_forest_hpo_fs_pruned" if pruned and selected_features else "random_forest_hpo_pruned" if pruned else "random_forest_hpo"
    model_path = output_dir / "models" / f"{method}.joblib"
    extra = _rf_extra_metrics(final_model)
    extra.update(
        {
            "validation_recall": val_metrics.get("recall", 0.0),
            "validation_f1_score": val_metrics.get("f1_score", 0.0),
            "optuna_best_value": float(study.best_value),
            "optuna_trials": len(study.trials),
            "pruning_type": "feature_selected_cost_complexity_tree_pruning"
            if pruned and selected_features
            else "cost_complexity_tree_pruning"
            if pruned
            else "none",
            "feature_selection_method": selection_method if selected_features else "none",
            "selected_feature_count": len(selected_features or []),
        }
    )
    if selected_features:
        _save_json(output_dir / "feature_selection" / f"{method}_features.json", selected_features)
        _save_json(output_dir / "feature_selection" / f"{method}_feature_scores.json", selected_scores)
        best_params["selected_feature_columns"] = selected_features
    return _finalize_tabular_result(
        method=method,
        model=final_model,
        test=test,
        X_test=X_test,
        y_test=y_test,
        metric_mask=metric_mask,
        threshold=threshold,
        output_dir=output_dir,
        model_path=model_path,
        train_time=train_time,
        hpo_time=hpo_time,
        params=best_params,
        extra_metrics=extra,
    )


def _xgb_extra_metrics(model: Any, model_path: Path | None) -> dict[str, Any]:
    clf = model.named_steps["clf"]
    booster = clf.get_booster()
    return {
        "n_estimators": int(getattr(clf, "n_estimators", 0) or 0),
        "max_depth": int(getattr(clf, "max_depth", 0) or 0),
        "xgboost_num_boosted_rounds": int(booster.num_boosted_rounds()),
        "model_json_size_bytes": _size_bytes(model_path),
    }


def run_xgboost_optuna(
    track_dir: Path,
    output_dir: Path,
    *,
    n_trials: int = 20,
    seed: int = 42,
    pruned: bool = False,
    feature_selection_top_k: int | None = None,
) -> BaselineResult:
    optuna = _import_optuna()
    from sklearn.pipeline import Pipeline  # type: ignore
    from xgboost import XGBClassifier  # type: ignore

    _, _, test, X_train, y_train, X_val, y_val, X_test, y_test, metric_mask = _read_tabular_track(track_dir)
    if X_val is None or y_val is None or len(X_val) == 0:
        raise ValueError("XGBoost Optuna requires a validation split")
    selected_features: list[str] | None = None
    selected_scores: dict[str, float] = {}
    selection_method = "none"
    if feature_selection_top_k:
        X_train, selected_features, selected_scores, selection_method = _select_tabular_features(
            X_train,
            y_train,
            model_kind="xgboost",
            top_k=feature_selection_top_k,
            seed=seed,
        )
        X_val = X_val[selected_features].copy()
        X_test = X_test[selected_features].copy()
    preprocessor = _tabular_preprocessor(X_train, scale_numeric=False)
    positives = max(1, int(y_train.sum()))
    negatives = max(1, int(len(y_train) - y_train.sum()))
    scale_pos_weight = negatives / positives

    def suggest_params(trial: Any) -> dict[str, Any]:
        if pruned:
            return {
                "n_estimators": trial.suggest_int("n_estimators", 25, 200, step=25),
                "max_depth": trial.suggest_int("max_depth", 2, 4),
                "learning_rate": trial.suggest_float("learning_rate", 0.01, 0.25, log=True),
                "subsample": trial.suggest_float("subsample", 0.55, 1.0),
                "colsample_bytree": trial.suggest_float("colsample_bytree", 0.45, 0.9),
                "gamma": trial.suggest_float("gamma", 0.5, 10.0),
                "min_child_weight": trial.suggest_int("min_child_weight", 4, 25),
                "reg_alpha": trial.suggest_float("reg_alpha", 0.0, 12.0),
                "reg_lambda": trial.suggest_float("reg_lambda", 1.0, 15.0),
                "scale_pos_weight": scale_pos_weight,
                "eval_metric": "logloss",
                "random_state": seed,
                "n_jobs": 1,
            }
        return {
            "n_estimators": trial.suggest_int("n_estimators", 100, 800, step=100),
            "max_depth": trial.suggest_int("max_depth", 3, 10),
            "learning_rate": trial.suggest_float("learning_rate", 0.01, 0.3, log=True),
            "subsample": trial.suggest_float("subsample", 0.5, 1.0),
            "colsample_bytree": trial.suggest_float("colsample_bytree", 0.5, 1.0),
            "gamma": trial.suggest_float("gamma", 0.0, 5.0),
            "min_child_weight": trial.suggest_int("min_child_weight", 1, 12),
            "reg_alpha": trial.suggest_float("reg_alpha", 0.0, 10.0),
            "reg_lambda": trial.suggest_float("reg_lambda", 0.0, 10.0),
            "scale_pos_weight": scale_pos_weight,
            "eval_metric": "logloss",
            "random_state": seed,
            "n_jobs": 1,
        }

    def objective(trial: Any) -> float:
        params = suggest_params(trial)
        model = Pipeline([("preprocess", preprocessor), ("clf", XGBClassifier(**params))])
        model.fit(X_train, y_train)
        scores = _predict_scores(model, X_val)
        score, metrics, _ = _score_validation(y_val, scores)
        if pruned:
            score -= 0.0015 * math.log1p(params["n_estimators"] * params["max_depth"])
        trial.set_user_attr("validation_f1", metrics.get("f1_score", 0.0))
        trial.set_user_attr("validation_recall", metrics.get("recall", 0.0))
        trial.report(score, step=0)
        if trial.should_prune():
            raise optuna.TrialPruned()
        return score

    study_name = "xgboost_fs_pruned" if pruned and selected_features else "xgboost_pruned" if pruned else "xgboost_hpo"
    study_path = output_dir / "optuna_studies" / f"{study_name}.db"
    study_path.parent.mkdir(parents=True, exist_ok=True)
    study = optuna.create_study(
        direction="maximize",
        study_name=study_name,
        storage=f"sqlite:///{study_path}",
        load_if_exists=True,
        sampler=optuna.samplers.TPESampler(seed=seed),
        pruner=optuna.pruners.MedianPruner(n_warmup_steps=0),
    )
    hpo_start = time.perf_counter()
    study.optimize(objective, n_trials=n_trials, show_progress_bar=False)
    hpo_time = time.perf_counter() - hpo_start

    best_params = suggest_params(study.best_trial)
    final_model = Pipeline([("preprocess", preprocessor), ("clf", XGBClassifier(**best_params))])
    start = time.perf_counter()
    final_model.fit(X_train, y_train)
    train_time = time.perf_counter() - start
    val_scores = _predict_scores(final_model, X_val)
    _, val_metrics, threshold = _score_validation(y_val, val_scores)
    method = "xgboost_hpo_fs_pruned" if pruned and selected_features else "xgboost_hpo_pruned" if pruned else "xgboost_hpo"
    model_path = output_dir / "models" / f"{method}.joblib"
    extra = {
        "validation_recall": val_metrics.get("recall", 0.0),
        "validation_f1_score": val_metrics.get("f1_score", 0.0),
        "optuna_best_value": float(study.best_value),
        "optuna_trials": len(study.trials),
        "pruning_type": "feature_selected_compact_booster_structure"
        if pruned and selected_features
        else "compact_booster_structure"
        if pruned
        else "none",
        "feature_selection_method": selection_method if selected_features else "none",
        "selected_feature_count": len(selected_features or []),
    }
    if selected_features:
        _save_json(output_dir / "feature_selection" / f"{method}_features.json", selected_features)
        _save_json(output_dir / "feature_selection" / f"{method}_feature_scores.json", selected_scores)
        best_params["selected_feature_columns"] = selected_features
    result = _finalize_tabular_result(
        method=method,
        model=final_model,
        test=test,
        X_test=X_test,
        y_test=y_test,
        metric_mask=metric_mask,
        threshold=threshold,
        output_dir=output_dir,
        model_path=model_path,
        train_time=train_time,
        hpo_time=hpo_time,
        params=best_params,
        extra_metrics=extra,
    )
    result.metrics.update(_xgb_extra_metrics(final_model, model_path))
    return result


class _MaskWeightsCallback:
    def __init__(self, masks: list[Any]) -> None:
        self.masks = masks

    def as_keras_callback(self) -> Any:
        import tensorflow as tf  # type: ignore

        masks = self.masks

        class MaskCallback(tf.keras.callbacks.Callback):
            def _apply(self) -> None:
                for weight, mask in zip(self.model.weights, masks):  # type: ignore[attr-defined]
                    weight.assign(weight * mask)

            def on_train_batch_end(self, batch: int, logs: dict[str, Any] | None = None) -> None:
                self._apply()

            def on_epoch_end(self, epoch: int, logs: dict[str, Any] | None = None) -> None:
                self._apply()

        return MaskCallback()


def _class_weight(y: Any) -> dict[int, float]:
    np = __import__("numpy")
    values, counts = np.unique(y, return_counts=True)
    total = float(sum(counts))
    if total == 0 or len(values) < 2:
        return {0: 1.0, 1: 1.0}
    return {int(value): total / (len(values) * float(count)) for value, count in zip(values, counts)}


def _build_cnn_lstm_model(input_shape: tuple[int, ...], params: dict[str, Any], seed: int) -> Any:
    import tensorflow as tf  # type: ignore

    tf.keras.utils.set_random_seed(seed)
    model = tf.keras.Sequential()
    model.add(tf.keras.layers.Input(shape=input_shape))
    for layer_idx in range(int(params["conv_layers"])):
        model.add(
            tf.keras.layers.Conv1D(
                filters=int(params[f"conv_filters_{layer_idx}"]),
                kernel_size=int(params["kernel_size"]),
                activation="relu",
                padding="same",
            )
        )
        model.add(tf.keras.layers.BatchNormalization())
    if input_shape[0] >= 4:
        model.add(tf.keras.layers.MaxPooling1D(pool_size=2))
    lstm = tf.keras.layers.LSTM(int(params["lstm_units"]))
    if bool(params.get("bidirectional", False)):
        model.add(tf.keras.layers.Bidirectional(lstm))
    else:
        model.add(lstm)
    model.add(tf.keras.layers.Dropout(float(params["dropout"])))
    model.add(tf.keras.layers.Dense(int(params["dense_units"]), activation="relu"))
    model.add(tf.keras.layers.Dense(1, activation="sigmoid"))
    optimizer = tf.keras.optimizers.Adam(learning_rate=float(params["learning_rate"]))
    model.compile(optimizer=optimizer, loss="binary_crossentropy", metrics=["accuracy"])
    return model


def _cnn_hpo_params(trial: Any, *, pruned: bool) -> dict[str, Any]:
    conv_layers = trial.suggest_int("conv_layers", 1, 2)
    params: dict[str, Any] = {
        "conv_layers": conv_layers,
        "kernel_size": trial.suggest_categorical("kernel_size", [2, 3, 5]),
        "lstm_units": trial.suggest_categorical("lstm_units", [16, 32, 64, 96]),
        "dense_units": trial.suggest_categorical("dense_units", [16, 32, 64]),
        "dropout": trial.suggest_float("dropout", 0.0, 0.45),
        "learning_rate": trial.suggest_float("learning_rate", 1e-4, 3e-3, log=True),
        "batch_size": trial.suggest_categorical("batch_size", [32, 64, 128]),
        "bidirectional": trial.suggest_categorical("bidirectional", [False, True]),
    }
    for idx in range(conv_layers):
        params[f"conv_filters_{idx}"] = trial.suggest_categorical(f"conv_filters_{idx}", [16, 32, 64])
    if pruned:
        params["target_sparsity"] = trial.suggest_float("target_sparsity", 0.35, 0.80)
    else:
        params["target_sparsity"] = 0.0
    return params


def _load_sequence_feature_names(track_dir: Path, feature_count: int) -> list[str]:
    path = track_dir / "feature_columns.json"
    if path.exists():
        try:
            values = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(values, list) and len(values) == feature_count:
                return [str(value) for value in values]
        except Exception:
            pass
    return [f"feature_{idx}" for idx in range(feature_count)]


def _select_sequence_features(
    X_train: Any,
    y_train: Any,
    *,
    top_k: int | None,
    feature_names: list[str],
    seed: int,
) -> tuple[Any, list[int], list[str], dict[str, float], str]:
    np = __import__("numpy")
    feature_count = int(X_train.shape[-1])
    if top_k is None or top_k <= 0 or top_k >= feature_count:
        indices = list(range(feature_count))
        return X_train, indices, feature_names, {}, "none"

    scores = None
    method = "train_class_separation"
    shap = _import_shap_optional()
    if shap is not None:
        try:
            import tensorflow as tf  # type: ignore

            selector_params = {
                "conv_layers": 1,
                "kernel_size": 3,
                "conv_filters_0": 16,
                "lstm_units": 16,
                "dense_units": 16,
                "dropout": 0.1,
                "learning_rate": 1e-3,
                "bidirectional": False,
            }
            sample_count = min(512, len(X_train))
            rng = np.random.default_rng(seed)
            sample_indices = rng.choice(len(X_train), size=sample_count, replace=False)
            X_small = X_train[sample_indices]
            y_small = y_train[sample_indices]
            selector_model = _build_cnn_lstm_model(tuple(X_train.shape[1:]), selector_params, seed)
            selector_model.fit(
                X_small,
                y_small,
                epochs=1,
                batch_size=min(128, max(16, sample_count)),
                class_weight=_class_weight(y_small),
                verbose=0,
            )
            background = X_small[: min(50, len(X_small))]
            explain = X_small[: min(100, len(X_small))]
            explainer = shap.GradientExplainer(selector_model, background)
            shap_values = explainer.shap_values(explain)
            if isinstance(shap_values, list):
                shap_values = shap_values[-1]
            shap_arr = np.asarray(shap_values)
            if shap_arr.ndim == 4 and shap_arr.shape[-1] in {1, 2}:
                shap_arr = shap_arr[..., -1]
            if shap_arr.ndim == 3:
                scores = np.abs(shap_arr).mean(axis=(0, 1))
            elif shap_arr.ndim == 2:
                scores = np.abs(shap_arr).mean(axis=0)
            method = "shap_gradient"
            tf.keras.backend.clear_session()
        except Exception:
            scores = None
    if scores is None:
        y = np.asarray(y_train).astype(int)
        positives = X_train[y == 1]
        negatives = X_train[y == 0]
        if len(positives) == 0 or len(negatives) == 0:
            scores = np.var(X_train, axis=(0, 1))
        else:
            pos_mean = positives.mean(axis=(0, 1))
            neg_mean = negatives.mean(axis=(0, 1))
            pooled_std = X_train.std(axis=(0, 1)) + 1e-8
            scores = np.abs(pos_mean - neg_mean) / pooled_std
    selected_indices = np.argsort(-scores)[:top_k].tolist()
    selected_indices = sorted(selected_indices)
    selected_names = [feature_names[idx] for idx in selected_indices]
    selected_scores = {feature_names[idx]: float(scores[idx]) for idx in selected_indices}
    return X_train[:, :, selected_indices], selected_indices, selected_names, selected_scores, method


def _make_pruning_masks(model: Any, target_sparsity: float) -> list[Any]:
    np = __import__("numpy")
    masks = []
    for weight in model.weights:
        arr = weight.numpy()
        if arr.ndim >= 2 and arr.size:
            threshold = np.quantile(np.abs(arr), min(max(target_sparsity, 0.0), 0.95))
            mask = (np.abs(arr) > threshold).astype(arr.dtype)
        else:
            mask = np.ones_like(arr, dtype=arr.dtype)
        masks.append(mask)
        weight.assign(arr * mask)
    return masks


def _model_sparsity(model: Any) -> dict[str, Any]:
    np = __import__("numpy")
    total = 0
    zeros = 0
    for weight in model.weights:
        arr = weight.numpy()
        total += int(arr.size)
        zeros += int(np.count_nonzero(arr == 0))
    return {
        "total_parameters": total,
        "zero_parameters": zeros,
        "sparsity": (zeros / total) if total else 0.0,
    }


def _save_sparse_weights_npz(model: Any, path: Path) -> int:
    np = __import__("numpy")
    arrays = {}
    for idx, weight in enumerate(model.weights):
        arr = weight.numpy()
        nonzero = np.nonzero(arr)
        arrays[f"w{idx}_shape"] = np.asarray(arr.shape, dtype=np.int64)
        arrays[f"w{idx}_idx"] = np.vstack(nonzero).astype(np.int32) if arr.size else np.empty((arr.ndim, 0), dtype=np.int32)
        arrays[f"w{idx}_val"] = arr[nonzero].astype(np.float32) if arr.size else np.empty((0,), dtype=np.float32)
    path.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(path, **arrays)
    return _size_bytes(path)


def _write_sequence_predictions(
    output_dir: Path,
    method: str,
    track_dir: Path,
    y_test: Any,
    scores: Any,
    threshold: float,
) -> tuple[Path, Any]:
    pd = __import__("pandas")
    pred = (scores >= threshold).astype(int)
    ids_path = track_dir / "test_sequence_ids.csv"
    if ids_path.exists():
        id_frame = pd.read_csv(ids_path)
        ids = id_frame["sequence_id"]
        sample_ids = id_frame["sample_id"] if "sample_id" in id_frame.columns else ids
        metric_mask = id_frame["window_role"].astype(str).eq("evaluate") if "window_role" in id_frame.columns else pd.Series(True, index=id_frame.index)
    else:
        ids = pd.Series(range(len(pred)))
        sample_ids = ids
        metric_mask = pd.Series(True, index=range(len(pred)))
    path = output_dir / "predictions" / f"{method}_predictions.csv"
    path.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(
        {
            "sequence_id": ids,
            "sample_id": sample_ids,
            "y_true": y_test,
            "y_pred": pred,
            "score": scores,
            "threshold": threshold,
        }
    ).to_csv(path, index=False)
    return path, metric_mask


def run_cnn_lstm_optuna(
    track_dir: Path,
    output_dir: Path,
    *,
    n_trials: int = 8,
    seed: int = 42,
    pruned: bool = False,
    epochs: int = 8,
    prune_finetune_epochs: int = 2,
    feature_selection_top_k: int | None = None,
) -> BaselineResult:
    optuna = _import_optuna()
    np = __import__("numpy")
    import tensorflow as tf  # type: ignore

    tf.keras.utils.set_random_seed(seed)
    X_train = np.load(track_dir / "X_train.npy")
    y_train = np.load(track_dir / "y_train.npy")
    X_val = np.load(track_dir / "X_val.npy")
    y_val = np.load(track_dir / "y_val.npy")
    X_test = np.load(track_dir / "X_test.npy")
    y_test = np.load(track_dir / "y_test.npy")
    if len(X_train) == 0 or len(X_val) == 0 or len(X_test) == 0:
        raise ValueError("CNN-LSTM sequence arrays are empty")
    feature_names = _load_sequence_feature_names(track_dir, int(X_train.shape[-1]))
    selected_feature_indices: list[int] | None = None
    selected_feature_names: list[str] | None = None
    selected_scores: dict[str, float] = {}
    sequence_selection_method = "none"
    if feature_selection_top_k:
        X_train, selected_feature_indices, selected_feature_names, selected_scores, sequence_selection_method = _select_sequence_features(
            X_train,
            y_train,
            top_k=feature_selection_top_k,
            feature_names=feature_names,
            seed=seed,
        )
        X_val = X_val[:, :, selected_feature_indices]
        X_test = X_test[:, :, selected_feature_indices]

    class ReportCallback(tf.keras.callbacks.Callback):
        def __init__(self, trial: Any) -> None:
            super().__init__()
            self.trial = trial

        def on_epoch_end(self, epoch: int, logs: dict[str, Any] | None = None) -> None:
            logs = logs or {}
            value = float(logs.get("val_accuracy", 0.0))
            self.trial.report(value, epoch)
            if self.trial.should_prune():
                raise optuna.TrialPruned()

    def objective(trial: Any) -> float:
        params = _cnn_hpo_params(trial, pruned=pruned)
        model = _build_cnn_lstm_model(tuple(X_train.shape[1:]), params, seed)
        callbacks: list[Any] = [
            tf.keras.callbacks.EarlyStopping(monitor="val_loss", patience=2, restore_best_weights=True),
            ReportCallback(trial),
        ]
        model.fit(
            X_train,
            y_train,
            validation_data=(X_val, y_val),
            epochs=epochs,
            batch_size=int(params["batch_size"]),
            callbacks=callbacks,
            class_weight=_class_weight(y_train),
            verbose=0,
        )
        if pruned:
            masks = _make_pruning_masks(model, float(params["target_sparsity"]))
            model.fit(
                X_train,
                y_train,
                validation_data=(X_val, y_val),
                epochs=prune_finetune_epochs,
                batch_size=int(params["batch_size"]),
                callbacks=[_MaskWeightsCallback(masks).as_keras_callback()],
                class_weight=_class_weight(y_train),
                verbose=0,
            )
        scores = model.predict(X_val, verbose=0).reshape(-1)
        score, metrics, _ = _score_validation(y_val, scores)
        if pruned:
            score -= 0.01 * float(params["target_sparsity"])
        trial.set_user_attr("validation_f1", metrics.get("f1_score", 0.0))
        trial.set_user_attr("validation_recall", metrics.get("recall", 0.0))
        tf.keras.backend.clear_session()
        return score

    study_name = "cnn_lstm_fs_pruned" if pruned and selected_feature_names else "cnn_lstm_pruned" if pruned else "cnn_lstm_hpo"
    study_path = output_dir / "optuna_studies" / f"{study_name}.db"
    study_path.parent.mkdir(parents=True, exist_ok=True)
    study = optuna.create_study(
        direction="maximize",
        study_name=study_name,
        storage=f"sqlite:///{study_path}",
        load_if_exists=True,
        sampler=optuna.samplers.TPESampler(seed=seed),
        pruner=optuna.pruners.MedianPruner(n_warmup_steps=1),
    )
    hpo_start = time.perf_counter()
    study.optimize(objective, n_trials=n_trials, show_progress_bar=False)
    hpo_time = time.perf_counter() - hpo_start

    params = _cnn_hpo_params(study.best_trial, pruned=pruned)
    model = _build_cnn_lstm_model(tuple(X_train.shape[1:]), params, seed)
    callbacks = [tf.keras.callbacks.EarlyStopping(monitor="val_loss", patience=3, restore_best_weights=True)]
    start = time.perf_counter()
    model.fit(
        X_train,
        y_train,
        validation_data=(X_val, y_val),
        epochs=epochs,
        batch_size=int(params["batch_size"]),
        callbacks=callbacks,
        class_weight=_class_weight(y_train),
        verbose=0,
    )
    masks = None
    if pruned:
        masks = _make_pruning_masks(model, float(params["target_sparsity"]))
        model.fit(
            X_train,
            y_train,
            validation_data=(X_val, y_val),
            epochs=prune_finetune_epochs,
            batch_size=int(params["batch_size"]),
            callbacks=[_MaskWeightsCallback(masks).as_keras_callback()],
            class_weight=_class_weight(y_train),
            verbose=0,
        )
    train_time = time.perf_counter() - start
    val_scores = model.predict(X_val, verbose=0).reshape(-1)
    _, val_metrics, threshold = _score_validation(y_val, val_scores)
    start = time.perf_counter()
    scores = model.predict(X_test, verbose=0).reshape(-1)
    infer_time = (time.perf_counter() - start) / max(1, len(X_test))
    method = "cnn_lstm_hpo_fs_pruned" if pruned and selected_feature_names else "cnn_lstm_hpo_pruned" if pruned else "cnn_lstm_hpo"
    model_path = output_dir / "models" / f"{method}.keras"
    model_path.parent.mkdir(parents=True, exist_ok=True)
    model.save(model_path, include_optimizer=False)
    sparse_path = None
    sparse_size = 0
    if pruned:
        sparse_path = output_dir / "models" / f"{method}_sparse_weights.npz"
        sparse_size = _save_sparse_weights_npz(model, sparse_path)
    pred_path, metric_mask = _write_sequence_predictions(output_dir, method, track_dir, y_test, scores, threshold)
    metric_indices = metric_mask.to_numpy() if hasattr(metric_mask, "to_numpy") else np.asarray(metric_mask)
    pred = (scores >= threshold).astype(int)
    metrics = binary_metrics(y_test[metric_indices], pred[metric_indices])
    metrics.update(
        {
            "avg_inference_time_sec": infer_time,
            "training_time_sec": train_time,
            "hpo_time_sec": hpo_time,
            "threshold": threshold,
            "threshold_selection": "validation_max_f1",
            "model_size_bytes": sparse_size if sparse_size else _size_bytes(model_path),
            "model_size_kb": (sparse_size if sparse_size else _size_bytes(model_path)) / 1024.0,
            "dense_keras_size_bytes": _size_bytes(model_path),
            "sparse_weights_size_bytes": sparse_size,
            "validation_recall": val_metrics.get("recall", 0.0),
            "validation_f1_score": val_metrics.get("f1_score", 0.0),
            "optuna_best_value": float(study.best_value),
            "optuna_trials": len(study.trials),
            "pruning_type": "feature_selected_magnitude_unstructured"
            if pruned and selected_feature_names
            else "magnitude_unstructured"
            if pruned
            else "none",
            "feature_selection_method": sequence_selection_method if selected_feature_names else "none",
            "selected_feature_count": len(selected_feature_names or []),
        }
    )
    metrics.update(_model_sparsity(model))
    _save_json(output_dir / "params" / f"{method}_params.json", params)
    if selected_feature_names:
        params["selected_feature_indices"] = selected_feature_indices
        params["selected_feature_columns"] = selected_feature_names
        _save_json(output_dir / "params" / f"{method}_params.json", params)
        _save_json(output_dir / "feature_selection" / f"{method}_features.json", selected_feature_names)
        _save_json(output_dir / "feature_selection" / f"{method}_feature_indices.json", selected_feature_indices)
        _save_json(output_dir / "feature_selection" / f"{method}_feature_scores.json", selected_scores)
    if masks is not None:
        metrics["target_sparsity"] = float(params["target_sparsity"])
    return BaselineResult(method, metrics, train_time, hpo_time, model_path, pred_path, params)


def write_pruned_outputs(results: list[BaselineResult], output_dir: Path) -> None:
    pd = __import__("pandas")
    output_dir.mkdir(parents=True, exist_ok=True)
    rows = []
    matrices = {}
    for result in results:
        row = {"method": result.method}
        for key, value in result.metrics.items():
            if key == "confusion_matrix":
                matrices[result.method] = value
            else:
                row[key] = value
        rows.append(row)
    frame = pd.DataFrame(rows)
    frame.to_csv(output_dir / "metrics_summary.csv", index=False)
    frame[
        [
            column
            for column in [
                "method",
                "accuracy",
                "precision",
                "recall",
                "f1_score",
                "avg_inference_time_sec",
                "model_size_kb",
                "sparsity",
                "selected_feature_count",
                "feature_selection_method",
                "training_time_sec",
                "hpo_time_sec",
                "optuna_trials",
                "pruning_type",
            ]
            if column in frame.columns
        ]
    ].to_csv(output_dir / "pruning_summary.csv", index=False)
    (output_dir / "confusion_matrices.json").write_text(json.dumps(matrices, ensure_ascii=True, indent=2) + "\n")
