# anniewatch

Embeddable log intelligence for Python. Zero dependencies.

You already have logs. anniewatch makes them smart — groups similar errors, detects anomalies, finds correlations, and scores system health. All in-process, no external services.

## Install

```bash
pip install anniewatch
```

## Usage

```python
import anniewatch as aw

# Log errors with optional context
aw.log(aw.ERROR, "connection refused to db:5432")
aw.log(aw.ERROR, "connection refused to db:5433", {"host": "db-01"})

# Get a full report
r = aw.audit()
print(r.health)          # 0-100
print(r.top_errors)      # grouped and ranked
print(r.anomalies)       # detected spikes
print(r.correlations)    # co-occurring errors
print(r.json())          # JSON export

# Health check
if aw.health() < 50:
    print("System degraded")

# Alert on anomalies
aw.on_spike(lambda a: print(f"ALERT: {a.description}"))

# Search
entries = aw.search("timeout", secs=600)
entries = aw.search("user_id", "u-123", secs=600)

# Time operations
with aw.Timer("db_query", threshold_ms=200):
    do_query()  # logs WARN if >200ms
```

## What it does

- **Groups similar errors** — `db:5432` and `db:5433` become one pattern
- **Detects anomalies** — z-score catches error rate spikes in real time
- **Finds correlations** — errors that consistently co-occur
- **Tracks escalations** — warnings that become errors
- **Captures fingerprints** — state snapshots when things go wrong
- **Scores health** — 0 to 100

## Integration with Python logging

```python
import logging
from anniewatch.logging_handler import AnnieWatchHandler

logging.getLogger().addHandler(AnnieWatchHandler())
# Now all standard logging flows into anniewatch
```

## License

MIT
