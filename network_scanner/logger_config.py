"""
logger_config.py — Centralised logging setup for Network Scanner.

Call :func:`setup_logging` once at application start-up.  All other modules
obtain their logger via ``logging.getLogger(__name__)`` and automatically
inherit the handlers and level configured here.

Two handlers are always created:
  - **StreamHandler** (stderr) — coloured output via *rich* at WARNING or above
    by default so normal console output stays clean.
  - **RotatingFileHandler** — writes every log record (DEBUG and above) to a
    timestamped file in *log_dir*, rotating at 5 MB with up to 3 backups.
"""

import logging
import logging.handlers
from datetime import datetime
from pathlib import Path

from rich.logging import RichHandler


def setup_logging(
    level: int = logging.WARNING,
    log_dir: str | Path = "logs",
    verbose: bool = False,
) -> logging.Logger:
    """
    Initialise the root logger and return it.

    Args:
        level:    Minimum log level for the *console* handler.
                  The file handler always captures DEBUG and above.
        log_dir:  Directory where rotating log files are stored.
        verbose:  Shortcut — if ``True``, sets the console handler to DEBUG
                  regardless of *level*.

    Returns:
        Configured root :class:`logging.Logger`.
    """
    if verbose:
        level = logging.DEBUG

    log_path = Path(log_dir)
    log_path.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    log_file = log_path / f"scan_{timestamp}.log"

    root_logger = logging.getLogger()
    root_logger.setLevel(logging.DEBUG)  # capture everything; handlers filter

    # ------------------------------------------------------------------
    # 1) Rich console handler — human-friendly, coloured
    # ------------------------------------------------------------------
    console_handler = RichHandler(
        level=level,
        show_time=True,
        show_path=False,
        rich_tracebacks=True,
        markup=True,
    )
    console_handler.setFormatter(logging.Formatter("%(message)s"))

    # ------------------------------------------------------------------
    # 2) Rotating file handler — full DEBUG log
    # ------------------------------------------------------------------
    file_handler = logging.handlers.RotatingFileHandler(
        filename=log_file,
        maxBytes=5 * 1024 * 1024,  # 5 MB
        backupCount=3,
        encoding="utf-8",
    )
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(
        logging.Formatter(
            fmt="%(asctime)s  %(levelname)-8s  %(name)s — %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
    )

    # Avoid duplicate handlers when called more than once (e.g. in tests)
    if not root_logger.handlers:
        root_logger.addHandler(console_handler)
        root_logger.addHandler(file_handler)
    else:
        root_logger.handlers.clear()
        root_logger.addHandler(console_handler)
        root_logger.addHandler(file_handler)

    logging.getLogger("scapy").setLevel(logging.WARNING)  # silence scapy verbosity

    root_logger.debug("Logging initialised — file: %s", log_file)
    return root_logger
