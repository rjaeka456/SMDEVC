from __future__ import annotations

from pathlib import Path
from typing import Iterable


def verify_same_test_groups(prepared_dir: Path, track: str, strict: bool = False) -> list[str]:
    pd = __import__("pandas")
    warnings = []
    manifest_path = prepared_dir / "splits" / "split_manifest.csv"
    if not manifest_path.exists():
        message = f"Missing split manifest: {manifest_path}"
        if strict:
            raise AssertionError(message)
        return [message]
    manifest = pd.read_csv(manifest_path)
    expected = set(manifest.loc[manifest["split"] == "test", "group_id"].astype(str))
    candidate_paths = [
        prepared_dir / "smdevc" / track / "test_metadata.csv",
        prepared_dir / "random_forest" / track / "test.csv",
        prepared_dir / "xgboost" / track / "test.csv",
        prepared_dir / "adaptive_random_forest" / track / "test.csv",
    ]
    for path in candidate_paths:
        if not path.exists():
            continue
        df = pd.read_csv(path)
        if "scenario_run_id" not in df.columns:
            continue
        groups = set(df["scenario_run_id"].astype(str))
        if groups != expected:
            message = f"Test groups in {path} do not match split_manifest.csv"
            if strict:
                raise AssertionError(message)
            warnings.append(message)
    return warnings
