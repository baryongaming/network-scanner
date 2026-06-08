"""
output.py — Formatting and persistence layer for Network Scanner.

Provides:
  - ``print_table``  – Rich terminal table with colour highlights
  - ``save_csv``     – Persist results to a timestamped CSV file
"""

import csv
import logging
from datetime import datetime
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich import box

from network_scanner.scanner import HostResult

logger = logging.getLogger(__name__)
console = Console()

# Colour scheme used throughout the table
_STYLE_HEADER    = "bold cyan"
_STYLE_IP        = "bold white"
_STYLE_MAC       = "dim white"
_STYLE_HOSTNAME  = "yellow"
_STYLE_OPEN_PORT = "bold green"
_STYLE_NO_PORTS  = "dim red"
_STYLE_BORDER    = "bright_blue"

# Human-readable service names for the most common well-known ports
_PORT_SERVICES: dict[int, str] = {
    21:   "FTP",
    22:   "SSH",
    23:   "Telnet",
    25:   "SMTP",
    53:   "DNS",
    80:   "HTTP",
    110:  "POP3",
    135:  "MS-RPC",
    139:  "NetBIOS",
    143:  "IMAP",
    443:  "HTTPS",
    445:  "SMB",
    3306: "MySQL",
    3389: "RDP",
    5900: "VNC",
    8080: "HTTP-alt",
    8443: "HTTPS-alt",
}


def _format_ports(ports: list[int]) -> str:
    """
    Render open ports as ``80(HTTP), 443(HTTPS)`` strings.

    Returns ``"—"`` when the list is empty so the table cell is never blank.
    """
    if not ports:
        return "—"
    parts = [
        f"{p}({_PORT_SERVICES[p]})" if p in _PORT_SERVICES else str(p)
        for p in ports
    ]
    return ", ".join(parts)


# ---------------------------------------------------------------------------
# Rich terminal table
# ---------------------------------------------------------------------------

def print_table(results: list[HostResult], title: str = "Network Scan Results") -> None:
    """
    Render *results* as a colour-coded Rich table to stdout.

    Args:
        results: Scan output from :func:`~network_scanner.scanner.run_scan`.
        title:   Table caption shown above the grid.
    """
    if not results:
        console.print("[bold red]No hosts discovered.[/bold red]")
        return

    table = Table(
        title=f"[bold cyan]{title}[/bold cyan]",
        box=box.ROUNDED,
        border_style=_STYLE_BORDER,
        show_lines=True,
        highlight=True,
    )

    # Define columns
    table.add_column("#",         style="dim",           justify="right",  width=4)
    table.add_column("IP Address",style=_STYLE_IP,        justify="left",   min_width=15)
    table.add_column("MAC Address",style=_STYLE_MAC,      justify="left",   min_width=18)
    table.add_column("Hostname",  style=_STYLE_HOSTNAME,  justify="left",   min_width=20)
    table.add_column("Open Ports",style=_STYLE_OPEN_PORT, justify="left",   min_width=30)

    for idx, host in enumerate(results, start=1):
        port_str = _format_ports(host.open_ports)
        port_style = _STYLE_OPEN_PORT if host.open_ports else _STYLE_NO_PORTS

        table.add_row(
            str(idx),
            host.ip,
            host.mac,
            host.hostname,
            f"[{port_style}]{port_str}[/{port_style}]",
        )

    console.print()
    console.print(table)

    # Summary footer
    total_open = sum(len(h.open_ports) for h in results)
    console.print(
        f"\n  [bold white]Hosts found:[/bold white] [cyan]{len(results)}[/cyan]   "
        f"[bold white]Total open ports:[/bold white] [green]{total_open}[/green]\n"
    )


# ---------------------------------------------------------------------------
# CSV export
# ---------------------------------------------------------------------------

_CSV_FIELDNAMES = ["ip", "mac", "hostname", "open_ports", "open_port_count"]


def save_csv(
    results: list[HostResult],
    output_dir: str | Path = "output",
    filename: str | None = None,
) -> Path:
    """
    Write *results* to a CSV file and return the resolved :class:`~pathlib.Path`.

    Args:
        results:    Scan output to persist.
        output_dir: Directory for the CSV file (created if absent).
        filename:   Override the auto-generated timestamped filename.

    Returns:
        :class:`~pathlib.Path` of the written file.

    Raises:
        OSError: if the file cannot be written (permissions, disk full, etc.).
    """
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    if filename is None:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"scan_{timestamp}.csv"

    filepath = output_path / filename
    logger.info("Writing CSV → %s", filepath)

    try:
        with filepath.open("w", newline="", encoding="utf-8") as csvfile:
            writer = csv.DictWriter(csvfile, fieldnames=_CSV_FIELDNAMES)
            writer.writeheader()

            for host in results:
                writer.writerow({
                    "ip":              host.ip,
                    "mac":             host.mac,
                    "hostname":        host.hostname,
                    "open_ports":      ";".join(str(p) for p in host.open_ports),
                    "open_port_count": len(host.open_ports),
                })

        logger.info("CSV saved — %d row(s) written.", len(results))
        console.print(f"[bold green]✔[/bold green]  Results saved to [cyan]{filepath}[/cyan]")
        return filepath

    except OSError as exc:
        logger.error("Failed to write CSV to %s: %s", filepath, exc)
        raise
