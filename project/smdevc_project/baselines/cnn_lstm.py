from __future__ import annotations

from pathlib import Path
import time

from smdevc_project.baselines.thresholds import tune_threshold_for_f1
from smdevc_project.evaluation.metrics import binary_metrics


def _class_weight(y: object) -> dict[int, float]:
    np = __import__("numpy")

    values, counts = np.unique(y, return_counts=True)
    total = float(sum(counts))
    if total == 0 or len(values) < 2:
        return {0: 1.0, 1: 1.0}
    return {int(value): total / (len(values) * float(count)) for value, count in zip(values, counts)}


def run_cnn_lstm(track_dir: Path, output_dir: Path, epochs: int = 5, batch_size: int = 64) -> tuple[dict[str, object], float]:
    np = __import__("numpy")
    pd = __import__("pandas")
    import tensorflow as tf  # type: ignore

    tf.keras.utils.set_random_seed(42)
    X_train = np.load(track_dir / "X_train.npy")
    y_train = np.load(track_dir / "y_train.npy")
    X_val = np.load(track_dir / "X_val.npy") if (track_dir / "X_val.npy").exists() else None
    y_val = np.load(track_dir / "y_val.npy") if (track_dir / "y_val.npy").exists() else None
    X_test = np.load(track_dir / "X_test.npy")
    y_test = np.load(track_dir / "y_test.npy")
    if len(X_train) == 0 or len(X_test) == 0:
        raise ValueError("CNN-LSTM sequence arrays are empty")
    model = tf.keras.Sequential(
        [
            tf.keras.layers.Input(shape=X_train.shape[1:]),
            tf.keras.layers.Conv1D(64, kernel_size=3, activation="relu", padding="same"),
            tf.keras.layers.BatchNormalization(),
            tf.keras.layers.MaxPooling1D(pool_size=2),
            tf.keras.layers.Conv1D(64, kernel_size=3, activation="relu", padding="same"),
            tf.keras.layers.BatchNormalization(),
            tf.keras.layers.Bidirectional(tf.keras.layers.LSTM(64)),
            tf.keras.layers.Dropout(0.25),
            tf.keras.layers.Dense(32, activation="relu"),
            tf.keras.layers.Dense(1, activation="sigmoid"),
        ]
    )
    model.compile(optimizer="adam", loss="binary_crossentropy", metrics=["accuracy"])
    validation_data = (X_val, y_val) if X_val is not None and y_val is not None and len(X_val) else None
    callbacks = []
    if validation_data is not None:
        callbacks = [
            tf.keras.callbacks.EarlyStopping(monitor="val_loss", patience=3, restore_best_weights=True),
            tf.keras.callbacks.ReduceLROnPlateau(monitor="val_loss", patience=2, factor=0.5),
        ]
    start = time.perf_counter()
    model.fit(
        X_train,
        y_train,
        validation_data=validation_data,
        epochs=epochs,
        batch_size=batch_size,
        callbacks=callbacks,
        class_weight=_class_weight(y_train),
        verbose=0,
    )
    train_time = time.perf_counter() - start
    threshold = 0.5
    val_metrics = {}
    if validation_data is not None:
        val_scores = model.predict(X_val, verbose=0).reshape(-1)
        threshold, val_metrics = tune_threshold_for_f1(y_val, val_scores)
    start = time.perf_counter()
    scores = model.predict(X_test, verbose=0).reshape(-1)
    infer_time = (time.perf_counter() - start) / max(1, len(X_test))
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
    output_dir.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(
        {
            "sequence_id": ids,
            "sample_id": sample_ids,
            "y_true": y_test,
            "y_pred": pred,
            "score": scores,
            "threshold": threshold,
        }
    ).to_csv(
        output_dir / "cnn_lstm_predictions.csv", index=False
    )
    metric_indices = metric_mask.to_numpy()
    metrics = binary_metrics(y_test[metric_indices], pred[metric_indices])
    metrics["avg_inference_time_sec"] = infer_time
    metrics["training_time_sec"] = train_time
    metrics["threshold"] = threshold
    metrics["threshold_selection"] = "validation_max_f1"
    if val_metrics:
        metrics["validation_recall"] = val_metrics.get("recall", 0.0)
        metrics["validation_f1_score"] = val_metrics.get("f1_score", 0.0)
    return metrics, train_time
