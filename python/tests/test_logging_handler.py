import logging
import pytest
from anniewatch.logging_handler import AnnieWatchHandler
import anniewatch as aw


def test_logging_handler_forwards_entries():
    aw.reset()
    logger = logging.getLogger("test_aw")
    logger.handlers.clear()
    logger.setLevel(logging.DEBUG)
    handler = AnnieWatchHandler()
    logger.addHandler(handler)

    logger.info("info message")
    logger.error("error message")
    logger.warning("warn message")

    r = aw.audit()
    assert r.total == 3
    assert r.errors == 1
    assert r.warns == 1
    logger.removeHandler(handler)
    aw.reset()


def test_logging_handler_captures_context():
    aw.reset()
    logger = logging.getLogger("myapp.db")
    logger.handlers.clear()
    logger.setLevel(logging.DEBUG)
    handler = AnnieWatchHandler()
    logger.addHandler(handler)

    logger.error("connection refused")

    entries = aw.errors(600)
    assert len(entries) == 1
    # ctx is a dict; check for the logger key
    assert entries[0].ctx.get("logger") == "myapp.db"
    logger.removeHandler(handler)
    aw.reset()


def test_logging_handler_with_engine():
    engine = aw.Engine()
    logger = logging.getLogger("test_engine")
    logger.handlers.clear()
    logger.setLevel(logging.DEBUG)
    handler = AnnieWatchHandler(engine=engine)
    logger.addHandler(handler)

    logger.error("test")
    assert engine.error_count() == 1
    logger.removeHandler(handler)
