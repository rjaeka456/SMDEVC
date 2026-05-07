from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any


SUPPORTED_SUFFIXES = {".csv", ".xlsx", ".xls"}


def require_pandas():
    try:
        import pandas as pd  # type: ignore

        return pd
    except ImportError as exc:
        raise SystemExit(
            "pandas is required for CICEVSE2024 schema discovery and preparation. "
            "Install project experiment dependencies first, e.g. `python3 -m pip install -r smdevc_project/requirements.txt`."
        ) from exc


@dataclass
class DiscoveryOverrides:
    network_timestamp_col: str | None = None
    network_start_time_col: str | None = None
    network_end_time_col: str | None = None
    network_label_col: str | None = None
    network_src_port_col: str | None = None
    network_dst_port_col: str | None = None
    network_protocol_col: str | None = None
    network_service_col: str | None = None
    host_timestamp_col: str | None = None
    host_label_col: str | None = None
    power_timestamp_col: str | None = None
    power_label_col: str | None = None

    @classmethod
    def from_namespace(cls, args: Any) -> "DiscoveryOverrides":
        values = {}
        for field_name in cls.__dataclass_fields__:
            cli_name = field_name
            values[field_name] = getattr(args, cli_name, None)
        return cls(**values)


@dataclass
class SchemaDiscoveryResult:
    file_summaries: list[dict[str, Any]] = field(default_factory=list)
    column_profile: dict[str, Any] = field(default_factory=dict)
    inferred_roles: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


ROLE_KEYWORDS = {
    "timestamp": ["timestamp", "time", "date", "stime", "starttime", "start_time"],
    "start_time": ["start", "start_time", "flow start", "stime"],
    "end_time": ["end", "end_time", "flow end", "etime"],
    "label": ["label", "class", "attack", "category", "target", "benign", "malicious"],
    "src_ip": ["src ip", "source ip", "srcip", "source"],
    "dst_ip": ["dst ip", "destination ip", "dstip", "destination"],
    "src_port": ["src port", "source port", "sport"],
    "dst_port": ["dst port", "destination port", "dport"],
    "protocol": ["protocol", "proto"],
    "service": ["service", "app", "application"],
    "packet": ["packet", "pkt", "fwd pkts", "bwd pkts"],
    "byte": ["byte", "bytes", "octet", "length"],
    "flow": ["flow", "flows"],
    "connection": ["connection", "conn"],
    "request": ["request", "req"],
    "station": ["evse", "station", "charger"],
    "session": ["session", "flow id", "flow_id"],
    "host": ["cpu", "memory", "mem", "hpc", "kernel", "syscall", "cache", "instruction"],
    "power": ["power", "current", "voltage", "watt", "ampere"],
}


def normalize_name(name: str) -> str:
    return " ".join(str(name).replace("_", " ").replace("-", " ").strip().lower().split())


def score_column(column: str, keywords: list[str]) -> int:
    normalized = normalize_name(column)
    score = 0
    for keyword in keywords:
        key = normalize_name(keyword)
        if normalized == key:
            score += 10
        elif key in normalized:
            score += 3
    return score


def choose_candidate(columns: list[str], role: str) -> tuple[str | None, list[str]]:
    scored = [(score_column(column, ROLE_KEYWORDS[role]), column) for column in columns]
    scored = [(score, column) for score, column in scored if score > 0]
    scored.sort(key=lambda item: (-item[0], item[1]))
    alternatives = [column for _, column in scored[:5]]
    return (alternatives[0] if alternatives else None), alternatives


def discover_files(origin: Path) -> tuple[dict[str, list[Path]], list[str]]:
    warnings: list[str] = []
    result = {"network": [], "host": [], "power": []}
    network_root = origin / "Network Traffic"
    primary_network = network_root / "csv"
    if primary_network.exists():
        result["network"].extend(_files_in(primary_network))
    elif network_root.exists():
        warnings.append(f"Primary network path not found: {primary_network}; scanning Network Traffic/**/csv instead")
        for csv_dir in sorted(network_root.glob("**/csv")):
            result["network"].extend(_files_in(csv_dir))
    else:
        warnings.append(f"Network root not found: {network_root}")

    for name in ["Host Event", "Host Events"]:
        host_root = origin / name
        if host_root.exists():
            result["host"].extend(_files_in(host_root))
    power_root = origin / "Power Consumption"
    if power_root.exists():
        result["power"].extend(_files_in(power_root))

    for modality in result:
        result[modality] = sorted(set(result[modality]))
    if not result["network"]:
        warnings.append("No network CSV/Excel files were discovered")
    return result, warnings


def _files_in(root: Path) -> list[Path]:
    return [path for path in root.rglob("*") if path.is_file() and path.suffix.lower() in SUPPORTED_SUFFIXES]


def read_sample(path: Path, sample_rows: int):
    pd = require_pandas()
    if path.suffix.lower() == ".csv":
        return pd.read_csv(path, nrows=sample_rows, low_memory=False)
    return pd.read_excel(path, nrows=sample_rows)


def count_rows(path: Path, strict: bool, warnings: list[str]) -> int | None:
    if path.suffix.lower() != ".csv":
        return None
    try:
        with path.open("rb") as handle:
            return max(0, sum(1 for _ in handle) - 1)
    except Exception as exc:
        message = f"Could not count rows in {path}: {exc}"
        if strict:
            raise
        warnings.append(message)
        return None


def infer_roles_for_columns(columns: list[str], modality: str, overrides: DiscoveryOverrides) -> dict[str, Any]:
    roles: dict[str, Any] = {}
    generic_roles = [
        "timestamp",
        "start_time",
        "end_time",
        "label",
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "protocol",
        "service",
        "packet",
        "byte",
        "flow",
        "connection",
        "request",
        "station",
        "session",
        "host",
        "power",
    ]
    for role in generic_roles:
        choice, alternatives = choose_candidate(columns, role)
        roles[role] = {"selected": choice, "alternatives": alternatives}

    lowered = {column.lower(): column for column in columns}

    def prefer(role: str, candidates: list[str]) -> None:
        for candidate in candidates:
            if candidate.lower() in lowered:
                selected = lowered[candidate.lower()]
                alternatives = roles.setdefault(role, {"selected": None, "alternatives": []})["alternatives"]
                roles[role]["selected"] = selected
                if selected not in alternatives:
                    alternatives.insert(0, selected)
                return

    if modality == "network":
        prefer("timestamp", ["bidirectional_first_seen_ms", "flow_start_ms", "start_time", "timestamp", "time"])
        prefer("start_time", ["bidirectional_first_seen_ms", "src2dst_first_seen_ms", "flow_start_ms", "start_time"])
        prefer("end_time", ["bidirectional_last_seen_ms", "src2dst_last_seen_ms", "flow_end_ms", "end_time"])
        prefer("packet", ["bidirectional_packets", "packets", "flow_packets", "total_packets"])
        prefer("byte", ["bidirectional_bytes", "bytes", "flow_bytes", "total_bytes"])
        prefer("service", ["application_name", "service", "application_category_name"])
        if not any(name.lower() in lowered for name in ["label", "attack", "class", "target", "binary_label"]):
            roles["label"] = {
                "selected": None,
                "alternatives": roles.get("label", {}).get("alternatives", []),
                "note": "No explicit attack label column found; preparation will infer binary_label from scenario filename.",
            }

    override_map = {
        "network": {
            "timestamp": overrides.network_timestamp_col,
            "start_time": overrides.network_start_time_col,
            "end_time": overrides.network_end_time_col,
            "label": overrides.network_label_col,
            "src_port": overrides.network_src_port_col,
            "dst_port": overrides.network_dst_port_col,
            "protocol": overrides.network_protocol_col,
            "service": overrides.network_service_col,
        },
        "host": {"timestamp": overrides.host_timestamp_col, "label": overrides.host_label_col},
        "power": {"timestamp": overrides.power_timestamp_col, "label": overrides.power_label_col},
    }
    for role, override in override_map.get(modality, {}).items():
        if override:
            roles.setdefault(role, {"selected": None, "alternatives": []})
            roles[role]["selected"] = override
            if override not in roles[role]["alternatives"]:
                roles[role]["alternatives"].insert(0, override)
            roles[role]["override"] = True
    return roles


def profile_frame(df: Any) -> dict[str, Any]:
    profile = {}
    for column in df.columns:
        series = df[column]
        samples = []
        for value in series.dropna().head(5).tolist():
            samples.append(str(value)[:120])
        profile[str(column)] = {
            "dtype": str(series.dtype),
            "missing": int(series.isna().sum()),
            "sample_values": samples,
        }
    return profile


def run_schema_discovery(
    origin: Path,
    output_dir: Path,
    overrides: DiscoveryOverrides | None = None,
    strict: bool = False,
    sample_rows: int = 200,
) -> SchemaDiscoveryResult:
    pd = require_pandas()
    overrides = overrides or DiscoveryOverrides()
    schema_dir = output_dir / "schema_discovery"
    schema_dir.mkdir(parents=True, exist_ok=True)
    files_by_modality, warnings = discover_files(origin)
    result = SchemaDiscoveryResult(warnings=warnings)
    modality_columns: dict[str, set[str]] = {"network": set(), "host": set(), "power": set()}

    for modality, paths in files_by_modality.items():
        for path in paths:
            summary: dict[str, Any] = {
                "modality": modality,
                "path": str(path),
                "relative_path": str(path.relative_to(origin)) if path.is_relative_to(origin) else str(path),
                "file_size_bytes": path.stat().st_size,
                "suffix": path.suffix.lower(),
            }
            try:
                if path.stat().st_size == 0:
                    raise ValueError("empty file")
                df = read_sample(path, sample_rows)
                summary["row_count"] = count_rows(path, strict, result.warnings)
                summary["column_count"] = int(len(df.columns))
                summary["columns"] = list(map(str, df.columns))
                summary["sample_row_count"] = int(len(df))
                summary["empty"] = bool(df.empty)
                result.column_profile[str(path)] = profile_frame(df)
                modality_columns[modality].update(map(str, df.columns))
            except Exception as exc:
                summary["error"] = str(exc)
                if strict:
                    raise
                result.warnings.append(f"Skipping malformed/empty file {path}: {exc}")
            result.file_summaries.append(summary)

    for modality, columns in modality_columns.items():
        result.inferred_roles[modality] = infer_roles_for_columns(sorted(columns), modality, overrides)

    file_summary_rows = []
    for item in result.file_summaries:
        row = dict(item)
        row["columns"] = "|".join(row.get("columns", []))
        file_summary_rows.append(row)
    if file_summary_rows:
        pd.DataFrame(file_summary_rows).to_csv(schema_dir / "file_schema_summary.csv", index=False)
    else:
        pd.DataFrame(columns=["modality", "path", "row_count", "column_count", "columns"]).to_csv(
            schema_dir / "file_schema_summary.csv", index=False
        )
    (schema_dir / "column_profile.json").write_text(json.dumps(result.column_profile, ensure_ascii=True, indent=2) + "\n")
    (schema_dir / "inferred_column_roles.json").write_text(json.dumps(result.inferred_roles, ensure_ascii=True, indent=2) + "\n")
    (schema_dir / "schema_warnings.log").write_text("\n".join(result.warnings) + ("\n" if result.warnings else ""))
    return result
