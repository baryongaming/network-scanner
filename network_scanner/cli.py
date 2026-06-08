"""
cli.py — Command-line interface for Network Scanner.

Entry point registered as ``network-scanner`` in pyproject.toml / setup.cfg.

Usage examples
--------------
Scan the default gateway subnet, display table, save CSV::

    sudo network-scanner -t 192.168.1.0/24

Scan specific ports only, verbose logging::

    sudo network-scanner -t 10.0.0.0/24 -p 22 80 443 8080 --verbose

Skip TCP port scanning (host discovery only), custom output dir::

    sudo network-scanner -t 172.16.0.0/24 --no-ports -o /tmp/scans

Faster ARP timeout, more port-scan threads::

    sudo network-scanner -t 192.168.0.0/24 --arp-timeout 1.0 --workers 100
"""

import argparse
import logging
import sys
from pathlib import Path

from rich.console import Console

from network_scanner.logger_config import setup_logging
from network_scanner.scanner import DEFAULT_PORTS, run_scan
from network_scanner.output import print_table, save_csv

console = Console()
logger = logging.getLogger(__name__)


def build_parser() -> argparse.ArgumentParser:
    """
    Construct and return the CLI argument parser.

    Keeping this as a separate function makes unit-testing easier.
    """
    parser = argparse.ArgumentParser(
        prog="network-scanner",
        description=(
            "Network Scanner — ARP host discovery + TCP port scanning\n"
            "Requires root/sudo for raw-socket (ARP) access."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sudo network-scanner -t 192.168.1.0/24\n"
            "  sudo network-scanner -t 10.0.0.0/24 -p 22 80 443 --verbose\n"
            "  sudo network-scanner -t 172.16.0.0/24 --no-ports -o /tmp/scans\n"
        ),
    )

    # ── Required ──────────────────────────────────────────────────────────────
    parser.add_argument(
        "-t", "--target",
        required=True,
        metavar="SUBNET",
        help="Target subnet in CIDR notation, e.g. 192.168.1.0/24",
    )

    # ── Port scanning ─────────────────────────────────────────────────────────
    port_group = parser.add_argument_group("Port scanning")
    port_group.add_argument(
        "-p", "--ports",
        nargs="+",
        type=int,
        metavar="PORT",
        default=None,
        help=(
            f"TCP ports to scan (default: {len(DEFAULT_PORTS)} common ports). "
            "Pass multiple values separated by spaces, e.g. -p 22 80 443."
        ),
    )
    port_group.add_argument(
        "--no-ports",
        action="store_true",
        help="Skip TCP port scanning; perform host discovery only.",
    )
    port_group.add_argument(
        "--port-timeout",
        type=float,
        default=0.5,
        metavar="SECS",
        help="Per-port TCP connect timeout in seconds (default: 0.5).",
    )
    port_group.add_argument(
        "--workers",
        type=int,
        default=50,
        metavar="N",
        help="Thread-pool size for concurrent port scanning (default: 50).",
    )

    # ── ARP options ───────────────────────────────────────────────────────────
    arp_group = parser.add_argument_group("ARP options")
    arp_group.add_argument(
        "--arp-timeout",
        type=float,
        default=2.0,
        metavar="SECS",
        help="Seconds to wait for ARP replies (default: 2.0).",
    )

    # ── Output ────────────────────────────────────────────────────────────────
    out_group = parser.add_argument_group("Output")
    out_group.add_argument(
        "-o", "--output-dir",
        default="output",
        metavar="DIR",
        help="Directory for CSV output files (default: ./output).",
    )
    out_group.add_argument(
        "--no-csv",
        action="store_true",
        help="Do not save results to CSV.",
    )
    out_group.add_argument(
        "--log-dir",
        default="logs",
        metavar="DIR",
        help="Directory for log files (default: ./logs).",
    )

    # ── Verbosity ─────────────────────────────────────────────────────────────
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable DEBUG-level logging to console.",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    """
    Application entry point.

    Args:
        argv: Argument list override (used in tests).  ``None`` → sys.argv[1:].

    Returns:
        Exit code: 0 on success, 1 on error.
    """
    parser = build_parser()
    args = parser.parse_args(argv)

    # ── Logging setup ─────────────────────────────────────────────────────────
    setup_logging(verbose=args.verbose, log_dir=args.log_dir)

    # ── Banner ────────────────────────────────────────────────────────────────
    console.print(
        "\n[bold cyan]╔══════════════════════════════════╗\n"
        "║      🔍  Network Scanner v1.0    ║\n"
        "╚══════════════════════════════════╝[/bold cyan]"
    )
    console.print(f"  Target  : [bold white]{args.target}[/bold white]")
    if not args.no_ports:
        port_list = args.ports or DEFAULT_PORTS
        console.print(f"  Ports   : [white]{len(port_list)} port(s)[/white]")
    else:
        console.print("  Ports   : [dim]skipped[/dim]")
    console.print()

    # ── Scan ──────────────────────────────────────────────────────────────────
    try:
        results = run_scan(
            subnet=args.target,
            ports=args.ports,
            arp_timeout=args.arp_timeout,
            port_timeout=args.port_timeout,
            port_workers=args.workers,
            skip_ports=args.no_ports,
        )
    except PermissionError as exc:
        console.print(f"[bold red]✖  Permission denied:[/bold red] {exc}")
        console.print("[yellow]Tip: re-run with sudo or as root.[/yellow]")
        return 1
    except Exception as exc:  # noqa: BLE001
        logger.exception("Unexpected error during scan.")
        console.print(f"[bold red]✖  Scan failed:[/bold red] {exc}")
        return 1

    # ── Display ───────────────────────────────────────────────────────────────
    print_table(results)

    # ── Save ──────────────────────────────────────────────────────────────────
    if not args.no_csv and results:
        try:
            save_csv(results, output_dir=args.output_dir)
        except OSError as exc:
            console.print(f"[bold red]✖  CSV write failed:[/bold red] {exc}")
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
