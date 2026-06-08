"""
tests/test_output.py — Unit tests for network_scanner.output
"""

import csv
from pathlib import Path

import pytest

from network_scanner.output import _format_ports, save_csv
from network_scanner.scanner import HostResult


# ────────────────────────────────────────────────────────────────────────────
# _format_ports
# ────────────────────────────────────────────────────────────────────────────

class TestFormatPorts:
    def test_empty_returns_dash(self):
        assert _format_ports([]) == "—"

    def test_known_port_includes_service_name(self):
        result = _format_ports([80])
        assert "80" in result
        assert "HTTP" in result

    def test_unknown_port_shows_number_only(self):
        result = _format_ports([12345])
        assert "12345" in result

    def test_multiple_ports(self):
        result = _format_ports([22, 443])
        assert "SSH" in result
        assert "HTTPS" in result


# ────────────────────────────────────────────────────────────────────────────
# save_csv
# ────────────────────────────────────────────────────────────────────────────

class TestSaveCsv:
    def _make_results(self) -> list[HostResult]:
        return [
            HostResult(ip="192.168.1.1", mac="aa:bb:cc:dd:ee:ff",
                       hostname="router.local", open_ports=[80, 443]),
            HostResult(ip="192.168.1.2", mac="11:22:33:44:55:66",
                       hostname="N/A", open_ports=[]),
        ]

    def test_csv_created(self, tmp_path):
        results = self._make_results()
        fp = save_csv(results, output_dir=tmp_path, filename="test_scan.csv")
        assert fp.exists()

    def test_csv_header_and_rows(self, tmp_path):
        results = self._make_results()
        fp = save_csv(results, output_dir=tmp_path, filename="test_scan.csv")

        with fp.open(newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            rows = list(reader)

        assert len(rows) == 2
        assert rows[0]["ip"] == "192.168.1.1"
        assert rows[0]["hostname"] == "router.local"
        assert rows[0]["open_port_count"] == "2"
        assert "80" in rows[0]["open_ports"]
        assert rows[1]["open_port_count"] == "0"

    def test_output_dir_created_if_absent(self, tmp_path):
        new_dir = tmp_path / "deep" / "nested" / "dir"
        save_csv(self._make_results(), output_dir=new_dir, filename="x.csv")
        assert new_dir.exists()

    def test_timestamped_filename_when_none(self, tmp_path):
        fp = save_csv(self._make_results(), output_dir=tmp_path)
        assert fp.name.startswith("scan_")
        assert fp.suffix == ".csv"

    def test_empty_results_creates_header_only(self, tmp_path):
        fp = save_csv([], output_dir=tmp_path, filename="empty.csv")
        with fp.open(newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            rows = list(reader)
        assert rows == []
