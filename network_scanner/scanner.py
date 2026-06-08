"""
scanner.py — Core scanning engine for Network Scanner.

Responsibilities:
  - ARP sweep to discover live hosts on a subnet
  - Reverse-DNS hostname resolution
  - TCP connect scan on a configurable port list
  - Returns structured ScanResult objects consumed by other modules
"""

import socket
import logging
import concurrent.futures
from dataclasses import dataclass, field
from typing import Optional

from scapy.layers.l2 import ARP, Ether
from scapy.sendrecv import srp

logger = logging.getLogger(__name__)

# Common TCP ports that are worth scanning on every target
DEFAULT_PORTS: list[int] = [
    21,    # FTP
    22,    # SSH
    23,    # Telnet
    25,    # SMTP
    53,    # DNS
    80,    # HTTP
    110,   # POP3
    135,   # MS-RPC
    139,   # NetBIOS
    143,   # IMAP
    443,   # HTTPS
    445,   # SMB
    3306,  # MySQL
    3389,  # RDP
    5900,  # VNC
    8080,  # HTTP-alt
    8443,  # HTTPS-alt
]


@dataclass
class HostResult:
    """Holds all scan data collected for a single host."""

    ip: str
    mac: str
    hostname: str = "N/A"
    open_ports: list[int] = field(default_factory=list)
    vendor: str = "Unknown"  # placeholder; extend with an OUI lookup if desired

    def __str__(self) -> str:  # pragma: no cover
        ports = ", ".join(str(p) for p in self.open_ports) or "None"
        return (
            f"HostResult(ip={self.ip}, mac={self.mac}, "
            f"hostname={self.hostname}, open_ports=[{ports}])"
        )


# ---------------------------------------------------------------------------
# ARP Discovery
# ---------------------------------------------------------------------------

def arp_scan(subnet: str, timeout: float = 2.0) -> list[tuple[str, str]]:
    """
    Send ARP requests to every IP in *subnet* and return responding hosts.

    Args:
        subnet:  CIDR notation, e.g. ``"192.168.1.0/24"``.
        timeout: Seconds to wait for responses after the last packet is sent.

    Returns:
        List of ``(ip_address, mac_address)`` tuples for every live host.

    Raises:
        PermissionError: if the process lacks raw-socket privileges.
        ValueError:      if *subnet* is not a valid CIDR string.
    """
    logger.info("Starting ARP scan on subnet: %s (timeout=%.1fs)", subnet, timeout)

    # Build ARP-who-has broadcast frame
    arp_request = ARP(pdst=subnet)
    broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = broadcast / arp_request

    try:
        answered, unanswered = srp(packet, timeout=timeout, verbose=False)
    except PermissionError as exc:
        logger.error("Insufficient privileges for ARP scan — run as root/sudo.")
        raise PermissionError(
            "ARP scanning requires raw-socket access. "
            "Re-run with sudo or as root."
        ) from exc
    except Exception as exc:
        logger.error("ARP scan failed: %s", exc)
        raise

    hosts: list[tuple[str, str]] = []
    for sent, received in answered:
        ip: str = received[ARP].psrc
        mac: str = received[Ether].src
        hosts.append((ip, mac))
        logger.debug("ARP reply: %s  →  %s", ip, mac)

    logger.info("ARP scan complete — %d host(s) discovered.", len(hosts))
    return hosts


# ---------------------------------------------------------------------------
# Hostname Resolution
# ---------------------------------------------------------------------------

def resolve_hostname(ip: str) -> str:
    """
    Attempt a reverse-DNS lookup for *ip*.

    Returns the hostname string on success or ``"N/A"`` on failure so that
    callers never have to handle ``None``.
    """
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        logger.debug("Resolved %s → %s", ip, hostname)
        return hostname
    except (socket.herror, socket.gaierror, OSError) as exc:
        logger.debug("Could not resolve %s: %s", ip, exc)
        return "N/A"


# ---------------------------------------------------------------------------
# TCP Port Scanning
# ---------------------------------------------------------------------------

def _probe_port(ip: str, port: int, timeout: float) -> Optional[int]:
    """
    Attempt a TCP connect to *ip*:*port*.

    Returns *port* if the connection succeeds (port open), else ``None``.
    This is intentionally a thin wrapper so it can be submitted to a thread pool.
    """
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            logger.debug("Port %d OPEN on %s", port, ip)
            return port
    except (ConnectionRefusedError, socket.timeout, OSError):
        return None


def scan_ports(
    ip: str,
    ports: list[int] | None = None,
    timeout: float = 0.5,
    max_workers: int = 50,
) -> list[int]:
    """
    Scan a list of TCP ports on *ip* using a thread pool.

    Args:
        ip:          Target IP address.
        ports:       Port numbers to probe.  Defaults to :data:`DEFAULT_PORTS`.
        timeout:     Per-port connection timeout in seconds.
        max_workers: Thread-pool size; higher values speed up scanning but
                     increase resource usage.

    Returns:
        Sorted list of open port numbers.
    """
    if ports is None:
        ports = DEFAULT_PORTS

    logger.info("Scanning %d TCP port(s) on %s", len(ports), ip)
    open_ports: list[int] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_port = {
            executor.submit(_probe_port, ip, port, timeout): port
            for port in ports
        }
        for future in concurrent.futures.as_completed(future_to_port):
            result = future.result()
            if result is not None:
                open_ports.append(result)

    open_ports.sort()
    logger.info("%s — open ports: %s", ip, open_ports or "none")
    return open_ports


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

def run_scan(
    subnet: str,
    ports: list[int] | None = None,
    arp_timeout: float = 2.0,
    port_timeout: float = 0.5,
    port_workers: int = 50,
    skip_ports: bool = False,
) -> list[HostResult]:
    """
    Full pipeline: ARP discovery → hostname resolution → TCP port scan.

    Args:
        subnet:       Target subnet in CIDR notation.
        ports:        TCP ports to scan (``None`` → :data:`DEFAULT_PORTS`).
        arp_timeout:  Seconds to wait for ARP replies.
        port_timeout: Per-port TCP connect timeout.
        port_workers: Thread-pool size for port scanning.
        skip_ports:   If ``True``, omit TCP scanning (faster host-only discovery).

    Returns:
        List of :class:`HostResult` objects, one per discovered host.
    """
    discovered = arp_scan(subnet, timeout=arp_timeout)

    if not discovered:
        logger.warning("No hosts found on %s.", subnet)
        return []

    results: list[HostResult] = []
    for ip, mac in discovered:
        hostname = resolve_hostname(ip)

        open_ports: list[int] = []
        if not skip_ports:
            open_ports = scan_ports(
                ip,
                ports=ports,
                timeout=port_timeout,
                max_workers=port_workers,
            )

        results.append(
            HostResult(ip=ip, mac=mac, hostname=hostname, open_ports=open_ports)
        )

    logger.info("Scan finished — %d host(s) in results.", len(results))
    return results
