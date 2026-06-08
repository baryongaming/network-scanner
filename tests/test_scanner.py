"""
tests/test_scanner.py — Unit tests for network_scanner.scanner

We mock Scapy and raw sockets so tests run without root privileges or
actual network activity.
"""

import socket
from unittest.mock import MagicMock, patch

import pytest

from network_scanner.scanner import (
    HostResult,
    _probe_port,
    arp_scan,
    resolve_hostname,
    run_scan,
    scan_ports,
)


# ────────────────────────────────────────────────────────────────────────────
# HostResult
# ────────────────────────────────────────────────────────────────────────────

class TestHostResult:
    def test_default_fields(self):
        h = HostResult(ip="10.0.0.1", mac="aa:bb:cc:dd:ee:ff")
        assert h.hostname == "N/A"
        assert h.open_ports == []
        assert h.vendor == "Unknown"

    def test_str_contains_ip(self):
        h = HostResult(ip="192.168.1.1", mac="00:11:22:33:44:55", open_ports=[80, 443])
        assert "192.168.1.1" in str(h)
        assert "80" in str(h)


# ────────────────────────────────────────────────────────────────────────────
# ARP scan
# ────────────────────────────────────────────────────────────────────────────

class TestArpScan:
    """Mock srp so no raw sockets are needed."""

    def _make_answered(self, hosts: list[tuple[str, str]]):
        """Build a fake srp answered list with ARP/Ether-like objects."""
        answered = []
        for ip, mac in hosts:
            recv = MagicMock()
            recv.__getitem__ = lambda self, cls: (
                MagicMock(psrc=ip) if cls.__name__ == "ARP" else MagicMock(src=mac)
            )
            # Patch indexing for ARP and Ether separately
            def make_getitem(ip_, mac_):
                def _getitem(self, cls):
                    from scapy.layers.l2 import ARP, Ether
                    if cls is ARP:
                        return MagicMock(psrc=ip_)
                    if cls is Ether:
                        return MagicMock(src=mac_)
                return _getitem
            recv.__class__.__getitem__ = make_getitem(ip, mac)
            answered.append((MagicMock(), recv))
        return answered

    @patch("network_scanner.scanner.srp")
    def test_returns_host_list(self, mock_srp):
        from scapy.layers.l2 import ARP, Ether

        ip, mac = "192.168.1.5", "aa:bb:cc:dd:ee:01"
        recv = MagicMock()
        recv.__getitem__ = lambda self_, cls: (
            MagicMock(psrc=ip) if cls is ARP else MagicMock(src=mac)
        )
        mock_srp.return_value = ([(MagicMock(), recv)], [])

        result = arp_scan("192.168.1.0/24", timeout=0.1)
        assert len(result) == 1
        assert result[0] == (ip, mac)

    @patch("network_scanner.scanner.srp")
    def test_empty_subnet(self, mock_srp):
        mock_srp.return_value = ([], [])
        result = arp_scan("10.0.0.0/24", timeout=0.1)
        assert result == []

    @patch("network_scanner.scanner.srp", side_effect=PermissionError("no caps"))
    def test_permission_error_re_raised(self, _mock_srp):
        with pytest.raises(PermissionError, match="raw-socket"):
            arp_scan("192.168.1.0/24")


# ────────────────────────────────────────────────────────────────────────────
# Hostname resolution
# ────────────────────────────────────────────────────────────────────────────

class TestResolveHostname:
    @patch("socket.gethostbyaddr", return_value=("router.local", [], ["192.168.1.1"]))
    def test_successful_resolution(self, _mock):
        assert resolve_hostname("192.168.1.1") == "router.local"

    @patch("socket.gethostbyaddr", side_effect=socket.herror)
    def test_failure_returns_na(self, _mock):
        assert resolve_hostname("10.0.0.1") == "N/A"

    @patch("socket.gethostbyaddr", side_effect=socket.gaierror)
    def test_gaierror_returns_na(self, _mock):
        assert resolve_hostname("10.0.0.2") == "N/A"


# ────────────────────────────────────────────────────────────────────────────
# Port scanning
# ────────────────────────────────────────────────────────────────────────────

class TestProbePort:
    @patch("socket.create_connection")
    def test_open_port(self, mock_conn):
        mock_conn.return_value.__enter__ = MagicMock(return_value=MagicMock())
        mock_conn.return_value.__exit__ = MagicMock(return_value=False)
        assert _probe_port("127.0.0.1", 80, 0.1) == 80

    @patch("socket.create_connection", side_effect=ConnectionRefusedError)
    def test_closed_port(self, _mock):
        assert _probe_port("127.0.0.1", 9999, 0.1) is None

    @patch("socket.create_connection", side_effect=socket.timeout)
    def test_timeout(self, _mock):
        assert _probe_port("10.0.0.1", 443, 0.1) is None


class TestScanPorts:
    @patch("network_scanner.scanner._probe_port")
    def test_returns_open_ports_sorted(self, mock_probe):
        # 80 and 443 open, everything else None
        def side_effect(ip, port, timeout):
            return port if port in (80, 443) else None
        mock_probe.side_effect = side_effect

        result = scan_ports("192.168.1.1", ports=[443, 80, 22, 8080], timeout=0.1)
        assert result == [80, 443]

    @patch("network_scanner.scanner._probe_port", return_value=None)
    def test_all_closed(self, _mock):
        assert scan_ports("192.168.1.1", ports=[22, 80, 443], timeout=0.1) == []


# ────────────────────────────────────────────────────────────────────────────
# Orchestrator
# ────────────────────────────────────────────────────────────────────────────

class TestRunScan:
    @patch("network_scanner.scanner.arp_scan", return_value=[])
    def test_empty_subnet_returns_empty(self, _mock):
        assert run_scan("10.0.0.0/24") == []

    @patch("network_scanner.scanner.scan_ports", return_value=[80, 443])
    @patch("network_scanner.scanner.resolve_hostname", return_value="host.local")
    @patch(
        "network_scanner.scanner.arp_scan",
        return_value=[("192.168.1.1", "aa:bb:cc:dd:ee:ff")],
    )
    def test_full_pipeline(self, _arp, _resolve, _ports):
        results = run_scan("192.168.1.0/24")
        assert len(results) == 1
        host = results[0]
        assert host.ip == "192.168.1.1"
        assert host.mac == "aa:bb:cc:dd:ee:ff"
        assert host.hostname == "host.local"
        assert host.open_ports == [80, 443]

    @patch("network_scanner.scanner.scan_ports")
    @patch("network_scanner.scanner.resolve_hostname", return_value="N/A")
    @patch(
        "network_scanner.scanner.arp_scan",
        return_value=[("10.0.0.1", "11:22:33:44:55:66")],
    )
    def test_skip_ports_does_not_call_scan_ports(self, _arp, _resolve, mock_scan):
        results = run_scan("10.0.0.0/24", skip_ports=True)
        mock_scan.assert_not_called()
        assert results[0].open_ports == []
