"""
tests/test_cli.py — Unit tests for network_scanner.cli
"""

from unittest.mock import MagicMock, patch

import pytest

from network_scanner.cli import build_parser, main
from network_scanner.scanner import HostResult


# ────────────────────────────────────────────────────────────────────────────
# Argument parser
# ────────────────────────────────────────────────────────────────────────────

class TestBuildParser:
    def setup_method(self):
        self.parser = build_parser()

    def test_target_required(self):
        with pytest.raises(SystemExit):
            self.parser.parse_args([])

    def test_target_parsed(self):
        args = self.parser.parse_args(["-t", "192.168.1.0/24"])
        assert args.target == "192.168.1.0/24"

    def test_custom_ports(self):
        args = self.parser.parse_args(["-t", "10.0.0.0/24", "-p", "22", "80", "443"])
        assert args.ports == [22, 80, 443]

    def test_no_ports_flag(self):
        args = self.parser.parse_args(["-t", "10.0.0.0/24", "--no-ports"])
        assert args.no_ports is True

    def test_defaults(self):
        args = self.parser.parse_args(["-t", "192.168.1.0/24"])
        assert args.arp_timeout == 2.0
        assert args.port_timeout == 0.5
        assert args.workers == 50
        assert args.output_dir == "output"
        assert args.verbose is False
        assert args.no_csv is False


# ────────────────────────────────────────────────────────────────────────────
# main()
# ────────────────────────────────────────────────────────────────────────────

_SAMPLE_RESULTS = [
    HostResult(ip="192.168.1.1", mac="aa:bb:cc:dd:ee:ff",
               hostname="router.local", open_ports=[80, 443]),
]


class TestMain:
    @patch("network_scanner.cli.save_csv")
    @patch("network_scanner.cli.print_table")
    @patch("network_scanner.cli.run_scan", return_value=_SAMPLE_RESULTS)
    @patch("network_scanner.cli.setup_logging")
    def test_success_returns_zero(self, _log, _scan, _table, _csv):
        code = main(["-t", "192.168.1.0/24"])
        assert code == 0

    @patch("network_scanner.cli.run_scan", side_effect=PermissionError("denied"))
    @patch("network_scanner.cli.setup_logging")
    def test_permission_error_returns_one(self, _log, _scan):
        code = main(["-t", "192.168.1.0/24"])
        assert code == 1

    @patch("network_scanner.cli.run_scan", side_effect=RuntimeError("boom"))
    @patch("network_scanner.cli.setup_logging")
    def test_unexpected_error_returns_one(self, _log, _scan):
        code = main(["-t", "192.168.1.0/24"])
        assert code == 1

    @patch("network_scanner.cli.save_csv")
    @patch("network_scanner.cli.print_table")
    @patch("network_scanner.cli.run_scan", return_value=_SAMPLE_RESULTS)
    @patch("network_scanner.cli.setup_logging")
    def test_no_csv_flag_skips_save(self, _log, _scan, _table, mock_csv):
        main(["-t", "192.168.1.0/24", "--no-csv"])
        mock_csv.assert_not_called()

    @patch("network_scanner.cli.save_csv")
    @patch("network_scanner.cli.print_table")
    @patch("network_scanner.cli.run_scan", return_value=[])
    @patch("network_scanner.cli.setup_logging")
    def test_empty_results_no_csv_written(self, _log, _scan, _table, mock_csv):
        code = main(["-t", "10.0.0.0/24"])
        mock_csv.assert_not_called()
        assert code == 0

    @patch(
        "network_scanner.cli.save_csv",
        side_effect=OSError("disk full"),
    )
    @patch("network_scanner.cli.print_table")
    @patch("network_scanner.cli.run_scan", return_value=_SAMPLE_RESULTS)
    @patch("network_scanner.cli.setup_logging")
    def test_csv_write_error_returns_one(self, _log, _scan, _table, _csv):
        code = main(["-t", "192.168.1.0/24"])
        assert code == 1
