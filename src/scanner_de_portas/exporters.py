from __future__ import annotations

import csv
import json
from collections.abc import Sequence
from enum import StrEnum
from pathlib import Path

from scanner_de_portas.models import ScanResult


class ExportFormat(StrEnum):
    JSON = "json"
    CSV = "csv"


FIELDNAMES = (
    "target",
    "resolved_ip",
    "port",
    "state",
    "latency_ms",
    "banner",
    "service_guess",
    "error",
    "scanned_at",
)


def detect_export_format(path: Path, requested: ExportFormat | None) -> ExportFormat:
    if requested:
        return requested

    suffix = path.suffix.lower()
    if suffix == ".json":
        return ExportFormat.JSON
    if suffix == ".csv":
        return ExportFormat.CSV
    raise ValueError("Informe --format json ou --format csv para extensoes desconhecidas.")


def export_results(path: Path, results: Sequence[ScanResult], export_format: ExportFormat) -> None:
    if export_format == ExportFormat.JSON:
        _export_json(path, results)
        return
    if export_format == ExportFormat.CSV:
        _export_csv(path, results)
        return
    raise ValueError(f"Formato de exportacao desconhecido: {export_format!r}.")


def _export_json(path: Path, results: Sequence[ScanResult]) -> None:
    path.write_text(
        json.dumps([result.as_dict() for result in results], indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


def _export_csv(path: Path, results: Sequence[ScanResult]) -> None:
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=FIELDNAMES)
        writer.writeheader()
        writer.writerows(result.as_dict() for result in results)
