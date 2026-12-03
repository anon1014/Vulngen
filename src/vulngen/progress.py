"""Progress reporting shared by the web UI, the command line, and the log file.

A reporter is any callable `report(message, fraction=None)`:
  - message:  a short, human-readable description of what is happening now
  - fraction: optional overall progress between 0.0 and 1.0

Every message also goes to the log file (VULNGEN_HOME/vulngen.log), so there is a record
even if the browser tab is closed.
"""

import logging
from collections.abc import Callable

from . import config

Reporter = Callable[..., None]

log = logging.getLogger("vulngen")
_configured = False


def setup_logging() -> None:
    """Send vulngen log messages to the log file (once per process)."""
    global _configured
    if _configured:
        return
    _configured = True
    log.setLevel(logging.INFO)
    try:
        config.LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        handler = logging.FileHandler(config.LOG_FILE, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(message)s"))
        log.addHandler(handler)
    except OSError:
        pass  # logging is best-effort; progress still reaches the screen


def ensure(report: Reporter | None = None) -> Reporter:
    """Return a reporter that logs every message, then forwards it to `report` (if any).

    Safe to call on a reporter that has already been wrapped.
    """
    if getattr(report, "_vulngen", False):
        return report
    setup_logging()

    def _report(message: str, fraction: float | None = None) -> None:
        log.info(message)
        if report is not None:
            report(message, fraction)

    _report._vulngen = True
    return _report


def scoped(report: Reporter | None, start: float, end: float) -> Reporter:
    """Map a sub-step's own 0..1 progress onto the [start, end] slice of the overall bar."""
    parent = ensure(report)

    def _report(message: str, fraction: float | None = None) -> None:
        parent(message, None if fraction is None else start + (end - start) * fraction)

    _report._vulngen = True
    return _report
