# blipwatch

Embeddable log intelligence for C++. One header. Zero dependencies.

Blipwatch is a single-header C++ library that turns your logs into actionable insights. It automatically groups similar errors, detects anomalies, finds correlations, and captures fingerprints when things go wrong.

**Not a logger. Not a platform. A brain for your logs.**

## Quick start

Copy `include/blipwatch.h` into your project.

```cpp
#include "blipwatch.h"

int main() {
    // Log
    blip::log(blip::ERROR, "connection refused to db:5432");
    blip::log(blip::ERROR, "connection refused to db:5433");
    blip::log(blip::ERROR, "connection refused to db:5434");
    blip::log(blip::ERROR, "payment timeout after 30000ms");

    // Ask
    auto r = blip::audit();
    // r.health         -> 45
    // r.top_errors[0]  -> "connection refused to db:<N>" (3x, trending)
    // r.anomalies      -> [trending: connection refused...]
}
```

## What it does

- **Groups similar errors** automatically. "db timeout on port 5432" and "db timeout on port 5433" become one group. Normalizes IPs, URLs, UUIDs, file paths, timestamps, hex strings, and long numbers.
- **Detects anomalies** using z-score statistics. Knows when your error rate is abnormal, not just high.
- **Finds correlations** between errors. "DB timeout always precedes payment failure."
- **Tracks escalations**. Warns you when a WARN becomes an ERROR.
- **Captures fingerprints** during anomalies. A snapshot of exactly what was happening when things broke: recent entries, error groups, rates, health score. Like a black box recorder.
- **Health score** (0-100). One number for "how broken is my app right now."

## API

### Log (3 functions)

```cpp
blip::log(blip::ERROR, "db timeout");                         // basic
blip::log(blip::ERROR, "db timeout", {{"host", "db-01"}});    // with context
blip::capture(ex);                                             // catch an exception
```

### Ask (5 functions)

```cpp
blip::audit()       // full report: errors, anomalies, correlations, fingerprints
blip::health()      // 0-100
blip::is_anomaly()  // bool
blip::errors(600)   // errors in last 10 min
blip::search("db")  // find matching entries
```

### Configure (4 functions)

```cpp
blip::sink("app.log")       // auto-write every log to a file
blip::on_spike(callback)    // get called when anomalies happen
blip::save("state.dat")     // persist state to disk
blip::load("state.dat")     // restore on restart
```

### Macros (optional, adds source location)

```cpp
BLIP(blip::ERROR, "msg")       // logs with file:line
BLIP_CATCH(ex)                  // capture exception with file:line
```

### Timer

```cpp
{
    blip::Timer t("db.query", 50); // auto-warns if >50ms
    do_query();
} // timer stops on scope exit, logs if slow
```

### Separate instances

```cpp
auto payments = blip::create(10000);
payments.log(blip::ERROR, "declined");
auto r = payments.audit();
```

## Build

Header-only. Just include it.

```bash
g++ -std=c++17 -O2 -o myapp myapp.cpp
```

Or with CMake:

```cmake
add_subdirectory(blipwatch)
target_link_libraries(myapp PRIVATE blipwatch)
```

## Install

**Copy the file:**
```bash
cp include/blipwatch.h /your/project/
```

**CMake FetchContent:**
```cmake
include(FetchContent)
FetchContent_Declare(blipwatch GIT_REPOSITORY https://github.com/blipwatch/blipwatch.git GIT_TAG main)
FetchContent_MakeAvailable(blipwatch)
target_link_libraries(myapp PRIVATE blipwatch)
```

**vcpkg** and **Conan** support coming soon.

## Requirements

- C++17
- No external dependencies

## Who it's for

Any C++ application that needs to know what's going wrong without adopting a monitoring platform. Especially useful for:

- Embedded systems and IoT
- Game engines
- Trading and financial systems
- Robotics
- Any environment where you can't ship logs to an external service

## License

MIT
