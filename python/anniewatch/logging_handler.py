"""
Bridge between Python's logging module and anniewatch.

Usage:
    import logging
    from anniewatch.logging_handler import AnnieWatchHandler

    handler = AnnieWatchHandler()
    logging.getLogger().addHandler(handler)

    # Now all standard logging flows into anniewatch
    logging.error("db timeout on host-01")
"""
import logging
from . import core

_LEVEL_MAP = {
    logging.DEBUG: core.DEBUG,
    logging.INFO: core.INFO,
    logging.WARNING: core.WARN,
    logging.ERROR: core.ERROR,
    logging.CRITICAL: core.FATAL,
}


class AnnieWatchHandler(logging.Handler):
    def __init__(self, engine=None, level=logging.NOTSET):
        super().__init__(level)
        self._engine = engine  # None = use global

    def emit(self, record):
        try:
            msg = self.format(record)
            aw_level = _LEVEL_MAP.get(record.levelno, core.INFO)
            ctx = {}
            if record.name:
                ctx["logger"] = record.name
            if record.funcName:
                ctx["func"] = record.funcName
            if record.pathname:
                ctx["file"] = f"{record.pathname}:{record.lineno}"
            if self._engine:
                self._engine.log(aw_level, msg, ctx)
            else:
                core.log(aw_level, msg, ctx)
        except Exception:
            self.handleError(record)
