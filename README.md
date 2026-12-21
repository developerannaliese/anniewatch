# anniewatch

Single-header C++17 library for in-process log analysis. Zero dependencies.

Groups similar errors, detects anomalies, finds correlations, tracks escalations, and captures state snapshots during incidents. Thread-safe.

## Install

Copy `include/anniewatch.h` into your project. That's the whole library.

```bash
cp anniewatch.h /your/project/include/
```

Or with CMake FetchContent:

```cmake
include(FetchContent)
FetchContent_Declare(anniewatch
    GIT_REPOSITORY https://github.com/developerannaliese/anniewatch.git
    GIT_TAG main)
FetchContent_MakeAvailable(anniewatch)
target_link_libraries(myapp PRIVATE anniewatch)
```

Requires C++17. Compile with `g++ -std=c++17` or equivalent.

## API

### Log

```cpp
#include "anniewatch.h"

// Basic
annie::log(annie::INFO, "server started on :8080");
annie::log(annie::ERROR, "connection refused to db:5432");

// With structured context
annie::log(annie::ERROR, "payment failed", {{"user_id", "u-123"}, {"amount", "49.99"}});

// Catch exceptions
try { do_thing(); }
catch (const std::exception& ex) {
    annie::capture(ex);  // logs type name, message
}
```

Levels: `annie::DEBUG`, `annie::INFO`, `annie::WARN`, `annie::ERROR`, `annie::FATAL`.

### Query

```cpp
// Full report
annie::Report r = annie::audit();
r.health;        // int 0-100
r.errors;        // total error count
r.error_rate;    // errors / total
r.top_errors;    // vector<ErrorGroup>, ranked
r.anomalies;     // vector<Anomaly>
r.correlations;  // vector<Correlation>
r.fingerprints;  // vector<Fingerprint>, captured during anomalies

// Individual queries
int h = annie::health();              // 0-100
bool bad = annie::is_anomaly();       // z-score > 3.0
auto errs = annie::errors(600);       // errors in last 10 min
auto hits = annie::search("timeout"); // text search
auto hits2 = annie::search("user_id", "u-123"); // context search
auto ts = annie::timeseries(60, 3600);           // per-minute for last hour

// JSON export
std::string json = r.json();
```

### Configure

```cpp
// Auto-write logs to file (only WARN and above)
annie::sink("app.log", annie::WARN);
annie::stop_sink();

// Get called when anomalies happen
annie::on_spike([](const annie::Anomaly& a) {
    std::cerr << "ALERT: " << a.description << "\n";
});

// Get called on every log entry
annie::on_log([](const annie::Entry& e) {
    if (e.level >= annie::ERROR) forward_to_pager(e);
});

// Persist state across restarts
annie::save("state.dat");
annie::load("state.dat");
```

### Timer

Measures operation duration. Logs a warning if it exceeds the threshold.

```cpp
void handle_request() {
    annie::Timer t("request", 200); // warn if >200ms
    // ... do work ...
} // timer stops on scope exit
```

### Separate instances

The global `annie::log()` etc. use a shared singleton. For isolated tracking:

```cpp
auto payments = annie::create(10000);  // buffer size
payments.log(annie::ERROR, "declined");
auto r = payments.audit();
```

### Macros

Optional. Adds source file and line number to entries.

```cpp
AW(annie::ERROR, "disk full");                 // file:line
ANNIE_CTX(annie::ERROR, "fail", ctx);           // file:line + context
ANNIE_CATCH(ex);                                // file:line + exception
ANNIE_CATCH_CTX(ex, ctx);                       // file:line + exception + context
```

## Features

| Feature | Description |
|---|---|
| Error grouping | Normalizes ports, IPs, URLs, UUIDs, file paths, timestamps, hex strings, numbers. `"db:5432"` and `"db:5433"` become one group. |
| Anomaly detection | Z-score with EMA baseline. Detects when error rate is statistically abnormal. |
| Correlation | Identifies errors that consistently co-occur within 60 seconds. |
| Escalation | Flags when a WARN-level message reappears as ERROR. |
| Fingerprinting | On anomaly: captures recent entries, active error groups, rates, health. Black box recorder. |
| Health score | 0-100. Factors in error rate, z-score, trending errors. |
| Thread-safe | All operations mutex-protected. Safe to call from any thread. |
| Bounded memory | Ring buffer (default 50k entries). Groups auto-pruned after 2000. |
| Persistence | Save/load to file. Handles messages with newlines and special characters. |
| File sink | Auto-write entries to a log file with configurable minimum level. |

## Benchmarks

Measured on Apple M-series.

| Operation | Ops | Time | Throughput |
|---|---|---|---|
| log(INFO, simple msg) | 100,000 | 38.0ms | 2,631,377 ops/s |
| log(ERROR, msg + context) | 100,000 | 9,895.6ms | 10,105 ops/s |
| log(ERROR, complex normalization) | 100,000 | 53,868.2ms | 1,856 ops/s |
| capture(exception) | 100,000 | 10,286.7ms | 9,721 ops/s |
| audit() on 10k entries | 1,000 | 18.6ms | 53,789 ops/s |
| health() on 10k entries | 1,000 | 28.8ms | 34,730 ops/s |
| search() on 50k entries | 100 | 30.6ms | 3,263 ops/s |
| errors() on 50k entries | 100 | 123.8ms | 808 ops/s |
| report.json() | 1,000 | 505.0ms | 1,980 ops/s |
| log() 4 threads | 100,000 | 49,565.5ms | 2,018 ops/s |

Run benchmarks yourself:

```bash
g++ -std=c++17 -O2 -pthread -o bench benchmarks/bench.cpp && ./bench
```

## Build

```bash
g++ -std=c++17 -O2 -o myapp myapp.cpp
```

CMake:

```cmake
add_subdirectory(anniewatch)
target_link_libraries(myapp PRIVATE anniewatch)
```

Run tests:

```bash
g++ -std=c++17 -o test tests/test.cpp && ./test
```

## License

MIT
