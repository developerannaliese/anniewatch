# blipwatch

Single-header C++17 library for in-process log analysis. Zero dependencies.

Groups similar errors, detects anomalies, finds correlations between errors, and captures state snapshots during incidents.

## Install

Copy `include/blipwatch.h` into your project.

## Usage

```cpp
#include "blipwatch.h"

// Log
blip::log(blip::ERROR, "connection refused to db:5432");
blip::log(blip::ERROR, "connection refused to db:5433");
blip::log(blip::ERROR, "payment timeout after 30000ms");

// Audit
auto r = blip::audit();
// r.health        → 45
// r.top_errors[0] → "connection refused to db:<N>" (2x)
// r.anomalies     → [{type: "trending", ...}]

// Exceptions
try { do_thing(); }
catch (const std::exception& ex) { blip::capture(ex); }
```

## API

```cpp
// Log
blip::log(level, message)
blip::log(level, message, {{"key", "value"}})
blip::capture(exception)

// Query
blip::audit()          // → Report (errors, anomalies, correlations, fingerprints, health)
blip::health()         // → int 0-100
blip::is_anomaly()     // → bool
blip::errors(seconds)  // → vector<Entry>
blip::search(text)     // → vector<Entry>

// Configure
blip::sink(filepath)          // write logs to file
blip::on_spike(callback)      // called on anomaly detection
blip::save(path) / blip::load(path)  // persist and restore state
```

**Macros** (optional, adds file and line to entries):

```cpp
BLIP(blip::ERROR, "message")
BLIP_CATCH(exception)
```

**Timer** (logs a warning if operation exceeds threshold):

```cpp
blip::Timer t("db.query", 50); // warns if >50ms
```

**Separate instances:**

```cpp
auto eng = blip::create();
eng.log(blip::ERROR, "msg");
eng.audit();
```

## Features

- **Error grouping** — normalizes IPs, ports, UUIDs, URLs, file paths, timestamps, and numbers so similar messages map to one group
- **Anomaly detection** — z-score based spike detection with EMA baseline
- **Correlation detection** — identifies errors that consistently co-occur within a time window
- **Escalation detection** — flags when a warning-level message reappears as an error
- **Fingerprinting** — captures a snapshot (recent entries, active groups, rates, health) when an anomaly is detected
- **Health score** — single 0-100 value derived from error rate, anomaly state, and trending errors
- **Thread-safe** — all operations are mutex-protected
- **Bounded memory** — ring buffer with configurable capacity, automatic group pruning

## Build

```bash
g++ -std=c++17 -o myapp myapp.cpp
```

CMake:

```cmake
add_subdirectory(blipwatch)
target_link_libraries(myapp PRIVATE blipwatch)
```

FetchContent:

```cmake
include(FetchContent)
FetchContent_Declare(blipwatch
    GIT_REPOSITORY https://github.com/developerannaliese/blipwatch.git
    GIT_TAG main)
FetchContent_MakeAvailable(blipwatch)
target_link_libraries(myapp PRIVATE blipwatch)
```

## Requirements

C++17. No external dependencies.

## License

MIT
