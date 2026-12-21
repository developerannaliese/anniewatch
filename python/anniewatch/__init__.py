"""
anniewatch — Log intelligence for Python. Zero dependencies.

Usage:
    import anniewatch as aw

    aw.log(aw.ERROR, "db timeout")
    aw.log(aw.ERROR, "db timeout", {"host": "db-01"})
    report = aw.audit()
    print(report.health)
    print(report.json())
"""

from anniewatch.core import (
    # Levels
    DEBUG,
    INFO,
    WARN,
    ERROR,
    FATAL,
    level_str,
    # Config
    Config,
    # Data types
    Entry,
    ErrorGroup,
    Anomaly,
    Correlation,
    TimePoint,
    Fingerprint,
    Report,
    # Normalizer
    normalize,
    # Engine
    Engine,
    # Timer
    Timer,
    # Module-level API
    configure,
    log,
    audit,
    health,
    is_anomaly,
    get_fingerprints,
    errors,
    search,
    search_ctx,
    timeseries,
    on_log,
    on_spike,
    save,
    load,
    reset,
)

__version__ = "1.1.0"

__all__ = [
    "DEBUG", "INFO", "WARN", "ERROR", "FATAL",
    "level_str",
    "Config",
    "Entry", "ErrorGroup", "Anomaly", "Correlation", "TimePoint", "Fingerprint", "Report",
    "normalize",
    "Engine",
    "Timer",
    "configure", "log", "audit", "health", "is_anomaly", "get_fingerprints",
    "errors", "search", "search_ctx", "timeseries",
    "on_log", "on_spike", "save", "load", "reset",
    "__version__",
]
