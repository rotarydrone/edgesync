from __future__ import annotations

import logging
import sys

LOGGER = logging.getLogger("edge_sync")

_SYMBOLS = {
    logging.DEBUG: "[*]",
    logging.INFO: "[+]",
    logging.WARNING: "[!]",
    logging.ERROR: "[-]",
    logging.CRITICAL: "[-]",
}


class _SymbolFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        record.symbol = _SYMBOLS.get(record.levelno, "[+]")
        return super().format(record)


def setup_logging(verbose: bool) -> logging.Logger:
    """Configure the package logger; ``verbose`` enables the [+]/[*] timeline."""
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(
        _SymbolFormatter("%(symbol)s %(asctime)s %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
    )
    LOGGER.handlers.clear()
    LOGGER.addHandler(handler)
    LOGGER.setLevel(logging.DEBUG if verbose else logging.WARNING)
    LOGGER.propagate = False
    return LOGGER
