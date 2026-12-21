# anniewatch

**Embeddable log intelligence.** One header (or one import). Zero dependencies.

You already have logs. anniewatch makes them smart.

```cpp
annie::log(annie::ERROR, "connection refused to db:5432");
annie::log(annie::ERROR, "connection refused to db:5433");

auto r = annie::audit();
// r.top_errors[0].count == 2  — grouped automatically
// r.top_errors[0].sample == "connection refused to db:5432"
```

anniewatch sits inside your process and watches your log stream. It automatically:

- **Groups similar errors** — `db:5432` and `db:5433` become one error pattern
- **Detects anomalies** — catches error rate spikes in real time (z-score)
- **Finds correlations** — "cache miss" always happens before "db timeout"
- **Tracks escalations** — a warning that becomes an error gets flagged
- **Captures fingerprints** — snapshots of system state when things go wrong
- **Scores health** — 0 to 100, factoring in error rate, trends, and anomalies

Think of it as a tiny embedded Datadog that runs in-process with zero infrastructure.

## Languages

| Language | Install | Directory |
|---|---|---|
| **C++17** | Copy `include/anniewatch.h` | `include/` |
| **Python** | `pip install anniewatch` | `python/` |
| **TypeScript** | `npm install anniewatch` | `typescript/` |
| **Go** | `go get github.com/developerannaliese/anniewatch-go` | `go/` |
| **Rust** | `cargo add anniewatch` | `rust/` |

## Quick start

### C++

```cpp
#include "anniewatch.h"

annie::log(annie::ERROR, "payment failed", {{"user_id", "u-123"}});

if (annie::health() < 50)
    std::cerr << "System degraded\n";

annie::on_spike([](const annie::Anomaly& a) {
    alert(a.description);
});
```

Build with any C++17 compiler: `g++ -std=c++17 -O2 myapp.cpp`

### Python

```python
import anniewatch as aw

aw.log(aw.ERROR, "payment failed", {"user_id": "u-123"})

if aw.health() < 50:
    print("System degraded")

aw.on_spike(lambda a: alert(a.description))
```

### TypeScript

```typescript
import * as aw from 'anniewatch';

aw.log(aw.ERROR, 'payment failed', { user_id: 'u-123' });

if (aw.health() < 50)
    console.error('System degraded');

aw.onSpike((a) => alert(a.description));
```

### Go

```go
import aw "github.com/developerannaliese/anniewatch-go"

aw.Log(aw.Error, "payment failed", aw.Context{"user_id": "u-123"})

if aw.Health() < 50 {
    log.Println("System degraded")
}

r := aw.Audit()
```

### Rust

```rust
anniewatch::log(anniewatch::ERROR, "payment failed", vec![
    ("user_id".into(), "u-123".into()),
]);

if anniewatch::health() < 50 {
    eprintln!("System degraded");
}
```

## Use cases

- **API server monitoring** — group and trend your 500s automatically
- **DDoS detection** — `on_spike()` fires when error rate is statistically abnormal
- **Background jobs** — fingerprints capture what happened right before a failure
- **Embedded/IoT** — no network, no external services, bounded memory
- **Dev environments** — `health()` gives you a 0-100 answer without paying for Sentry

See `examples/` for runnable DDoS detection demos in all five languages.

## API reference

### Log

```cpp
// Basic
annie::log(annie::ERROR, "db timeout");
// With context
annie::log(annie::ERROR, "payment failed", {{"user_id", "u-123"}});
// Catch exceptions
annie::capture(ex);
```

Levels: `DEBUG`, `INFO`, `WARN`, `ERROR`, `FATAL`.

### Query

```cpp
annie::Report r = annie::audit();  // full report
int h = annie::health();           // 0-100
bool bad = annie::is_anomaly();    // z-score > threshold
auto errs = annie::errors(600);    // errors in last 10 min
auto hits = annie::search("timeout");
std::string json = r.json();
```

### Configure

```cpp
annie::sink("app.log", annie::WARN);        // auto-write to file
annie::on_spike([](auto& a) { ... });       // alert on anomalies
annie::on_log([](auto& e) { ... });         // hook every entry
annie::on_evict([](auto& e) { ... });       // notified when ring buffer evicts
annie::save("state.dat");                   // persist across restarts
```

### Separate instances

```cpp
auto payments = annie::create(10000);
payments.log(annie::ERROR, "declined");
auto r = payments.audit();
```

## Features

| Feature | How it works |
|---|---|
| Error grouping | Normalizes ports, IPs, URLs, UUIDs, paths, timestamps, hex, numbers. `db:5432` and `db:5433` become one group. |
| Anomaly detection | Z-score with EMA baseline. Fires `on_spike` when statistically abnormal. |
| Correlation | Identifies errors that consistently co-occur within a time window. |
| Escalation | Flags when a WARN reappears as ERROR. |
| Fingerprinting | On anomaly: captures recent entries, active error groups, rates, health. Black box recorder. |
| Health score | 0-100. Factors in error rate, z-score, trending errors. |
| Eviction callback | `on_evict` fires when the ring buffer is full and an entry is about to be overwritten. |
| Thread safety | All operations mutex-protected. Safe from any thread. |
| Bounded memory | Ring buffer (default 50k entries). Groups auto-pruned after 2000. |
| Persistence | Save/load state to file. |

## Benchmarks

Measured on Apple M-series (C++ implementation).

| Operation | Ops | Time | Throughput |
|---|---|---|---|
| log(INFO, simple msg) | 100,000 | 38ms | 2.6M ops/s |
| log(ERROR, msg + context) | 100,000 | 9.9s | 10K ops/s |
| audit() on 10k entries | 1,000 | 19ms | 54K ops/s |
| health() on 10k entries | 1,000 | 29ms | 35K ops/s |
| search() on 50k entries | 100 | 31ms | 3.3K ops/s |

```bash
g++ -std=c++17 -O2 -pthread -o bench benchmarks/bench.cpp && ./bench
```

## Build & test

```bash
# C++
g++ -std=c++17 -pthread -o test tests/test.cpp && ./test

# Python
cd python && pip install pytest && pytest tests/ -v

# Go
cd go && go test -v -race ./...

# TypeScript
cd typescript && npm install && npm test

# Rust
cd rust && cargo test
```

## Fuzzing

```bash
clang++ -std=c++17 -fsanitize=fuzzer,address -o fuzz_normalize fuzz/fuzz_normalize.cpp
./fuzz_normalize
```

## License

MIT
