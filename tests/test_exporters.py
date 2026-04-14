import csv
import json
from datetime import UTC, datetime

from scanner_de_portas.exporters import ExportFormat, detect_export_format, export_results
from scanner_de_portas.models import ScanResult, ScanState


def _sample_result():
    return ScanResult(
        target="localhost",
        resolved_ip="127.0.0.1",
        port=80,
        state=ScanState.OPEN,
        latency_ms=1.23,
        banner="HTTP/1.0 200 OK",
        service_guess="http",
        error=None,
        scanned_at=datetime.now(UTC).isoformat(),
    )


def test_detect_export_format_from_suffix(tmp_path):
    assert detect_export_format(tmp_path / "results.json", None) == ExportFormat.JSON
    assert detect_export_format(tmp_path / "results.csv", None) == ExportFormat.CSV


def test_export_json(tmp_path):
    output = tmp_path / "results.json"
    export_results(output, [_sample_result()], ExportFormat.JSON)

    data = json.loads(output.read_text(encoding="utf-8"))
    assert data[0]["target"] == "localhost"
    assert data[0]["state"] == "open"


def test_export_csv(tmp_path):
    output = tmp_path / "results.csv"
    export_results(output, [_sample_result()], ExportFormat.CSV)

    with output.open(encoding="utf-8", newline="") as file:
        rows = list(csv.DictReader(file))

    assert rows[0]["target"] == "localhost"
    assert rows[0]["port"] == "80"
