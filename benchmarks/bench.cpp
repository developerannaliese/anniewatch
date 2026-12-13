// anniewatch benchmarks
#include "../include/anniewatch.h"
#include <iostream>
#include <iomanip>
#include <chrono>
#include <string>
#include <vector>
#include <thread>

using Clock = std::chrono::steady_clock;

struct Result {
    std::string name;
    int ops;
    double ms;
    double ops_per_sec() const { return ops / (ms / 1000.0); }
};

void print(const Result& r) {
    std::cout << "  " << std::setw(35) << std::left << r.name
              << std::setw(10) << std::right << r.ops << " ops  "
              << std::setw(8) << std::fixed << std::setprecision(1) << r.ms << " ms  "
              << std::setw(12) << std::setprecision(0) << r.ops_per_sec() << " ops/s\n";
}

int main() {
    std::cout << "\n  anniewatch benchmarks\n";
    std::cout << "  ──────────────────────────────────────────────────────────────\n\n";

    const int N = 100000;

    // 1. Raw ingest throughput
    {
        annie::Engine e;
        auto t0 = Clock::now();
        for (int i = 0; i < N; i++)
            e.log(annie::INFO, "request processed successfully");
        auto t1 = Clock::now();
        double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
        print({"log(INFO, simple msg)", N, ms});
    }

    // 2. Ingest with context
    {
        annie::Engine e;
        auto t0 = Clock::now();
        for (int i = 0; i < N; i++)
            e.log(annie::ERROR, "connection refused to db:5432", {{"host", "db-01"}, {"retry", "3"}});
        auto t1 = Clock::now();
        double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
        print({"log(ERROR, msg + context)", N, ms});
    }

    // 3. Ingest with normalization-heavy messages
    {
        annie::Engine e;
        std::vector<std::string> msgs = {
            "timeout on https://api.example.com/v1/users after 30000ms",
            "auth failed for user@example.com from 192.168.1.100",
            "file not found: /var/log/app/sessions/sess_abc123.tmp",
            "request 550e8400-e29b-41d4-a716-446655440000 failed with {\"error\":\"bad\"}",
        };
        auto t0 = Clock::now();
        for (int i = 0; i < N; i++)
            e.log(annie::ERROR, msgs[i % msgs.size()]);
        auto t1 = Clock::now();
        double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
        print({"log(ERROR, complex normalization)", N, ms});
    }

    // 4. Exception capture
    {
        annie::Engine e;
        std::runtime_error ex("connection refused");
        auto t0 = Clock::now();
        for (int i = 0; i < N; i++)
            e.capture(ex);
        auto t1 = Clock::now();
        double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
        print({"capture(exception)", N, ms});
    }

    // 5. audit()
    {
        annie::Engine e;
        for (int i = 0; i < 10000; i++) {
            e.log(annie::INFO, "ok " + std::to_string(i % 100));
            if (i % 10 == 0) e.log(annie::ERROR, "fail type " + std::to_string(i % 20));
            if (i % 20 == 0) e.log(annie::WARN, "slow query " + std::to_string(i % 15));
        }
        int ops = 1000;
        auto t0 = Clock::now();
        for (int i = 0; i < ops; i++)
            e.audit();
        auto t1 = Clock::now();
        double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
        print({"audit() on 10k entries", ops, ms});
    }

    // 6. health()
    {
        annie::Engine e;
        for (int i = 0; i < 10000; i++)
            e.log(i % 5 == 0 ? annie::ERROR : annie::INFO, "msg " + std::to_string(i));
        int ops = 1000;
        auto t0 = Clock::now();
        for (int i = 0; i < ops; i++)
            e.health();
        auto t1 = Clock::now();
        double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
        print({"health() on 10k entries", ops, ms});
    }

    // 7. search()
    {
        annie::Engine e;
        for (int i = 0; i < 50000; i++)
            e.log(annie::INFO, "request " + std::to_string(i) + " processed");
        int ops = 100;
        auto t0 = Clock::now();
        for (int i = 0; i < ops; i++)
            e.search("request 25000", 99999);
        auto t1 = Clock::now();
        double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
        print({"search() on 50k entries", ops, ms});
    }

    // 8. errors()
    {
        annie::Engine e;
        for (int i = 0; i < 50000; i++)
            e.log(annie::ERROR, "error " + std::to_string(i));
        int ops = 100;
        auto t0 = Clock::now();
        for (int i = 0; i < ops; i++)
            e.errors(99999);
        auto t1 = Clock::now();
        double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
        print({"errors() on 50k entries", ops, ms});
    }

    // 9. JSON export
    {
        annie::Engine e;
        for (int i = 0; i < 5000; i++) {
            e.log(annie::ERROR, "error type " + std::to_string(i % 50));
            e.log(annie::INFO, "ok");
        }
        auto r = e.audit();
        int ops = 1000;
        auto t0 = Clock::now();
        for (int i = 0; i < ops; i++)
            r.json();
        auto t1 = Clock::now();
        double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
        print({"report.json()", ops, ms});
    }

    // 10. Multi-thread ingest
    {
        annie::Engine e;
        int per_thread = N / 4;
        auto t0 = Clock::now();
        std::vector<std::thread> threads;
        for (int t = 0; t < 4; t++) {
            threads.emplace_back([&, t]() {
                for (int i = 0; i < per_thread; i++)
                    e.log(annie::ERROR, "thread " + std::to_string(t) + " msg " + std::to_string(i));
            });
        }
        for (auto& t : threads) t.join();
        auto t1 = Clock::now();
        double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
        print({"log() 4 threads", N, ms});
    }

    std::cout << "\n  ──────────────────────────────────────────────────────────────\n\n";
}
