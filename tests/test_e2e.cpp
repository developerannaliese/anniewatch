// anniewatch e2e tests — comprehensive lifecycle scenarios
#include "../include/anniewatch.h"
#include <iostream>
#include <cassert>
#include <thread>
#include <atomic>
#include <fstream>
#include <chrono>
#include <cstdio>
#include <vector>
#include <string>

int run = 0, pass = 0;
#define T(name) std::cout << "  " << (++run) << ". " << name << "... "; try {
#define OK pass++; std::cout << "OK\n"; } catch (const std::exception& e) { std::cout << "FAIL: " << e.what() << "\n"; }
#define C(x) if (!(x)) throw std::runtime_error(#x)

int main() {
    std::cout << "\n  anniewatch e2e test suite\n  ──────────────────────────────────\n\n";

    // ═══════════════════════════════════════════════════════════
    //  Scenario 1: API Server Simulation
    // ═══════════════════════════════════════════════════════════

    T("S1: API server simulation — logging, grouping, escalation, audit") {
        annie::Engine e;

        // Log 100 normal requests
        for (int i = 0; i < 100; i++) {
            e.log(annie::INFO, "GET /api/users 200 OK", {{"req_id", std::to_string(i)}});
        }

        // Log 10 errors with similar patterns (should group)
        for (int i = 0; i < 10; i++) {
            e.log(annie::ERROR, "Connection timeout to 192.168.1." + std::to_string(i + 1),
                  {{"attempt", std::to_string(i)}});
        }

        // Log 5 warnings that then escalate to errors (escalation detection)
        for (int i = 0; i < 5; i++) {
            e.log(annie::WARN, "disk usage at " + std::to_string(80 + i) + "%");
        }
        for (int i = 0; i < 5; i++) {
            e.log(annie::ERROR, "disk usage at " + std::to_string(90 + i) + "%");
        }

        auto report = e.audit();
        C(report.total == 120);
        C(report.errors == 15);
        // top_errors should have grouped the 10 connection timeouts into 1 group
        bool found_timeout_group = false;
        for (auto& g : report.top_errors) {
            if (g.sample.find("Connection timeout") != std::string::npos) {
                C(g.count == 10);
                found_timeout_group = true;
            }
        }
        C(found_timeout_group);
        // Health should reflect the error rate (15/120 = 12.5% > 10%)
        C(report.health < 100);
    } OK

    // ═══════════════════════════════════════════════════════════
    //  Scenario 2: DDoS Spike Detection
    // ═══════════════════════════════════════════════════════════

    T("S2: DDoS spike detection — anomaly after burst") {
        annie::Config cfg;
        cfg.anomaly_threshold = 2.0;
        cfg.fingerprint_cooldown_secs = 0;
        annie::Engine e(cfg);

        // Baseline: 50 INFO entries
        for (int i = 0; i < 50; i++) {
            e.log(annie::INFO, "baseline request " + std::to_string(i));
        }

        // Sudden burst: 200 errors
        for (int i = 0; i < 200; i++) {
            e.log(annie::ERROR, "attack packet from 10.0.0." + std::to_string(i % 256));
        }

        auto report = e.audit();
        // Health should have dropped significantly
        C(report.health < 80);
        // Error rate is 200/250 = 80%
        C(report.errors == 200);
    } OK

    // ═══════════════════════════════════════════════════════════
    //  Scenario 3: Correlation Detection
    // ═══════════════════════════════════════════════════════════

    T("S3: Correlation detection — co-occurring errors") {
        annie::Engine e;

        // Repeatedly log two errors in sequence
        for (int i = 0; i < 15; i++) {
            e.log(annie::ERROR, "auth service down");
            e.log(annie::ERROR, "user session expired");
        }

        auto report = e.audit();
        // Should detect correlation between the two
        C(report.correlations.size() >= 1);
        bool found = false;
        for (auto& c : report.correlations) {
            if ((c.error_a.find("auth") != std::string::npos && c.error_b.find("session") != std::string::npos) ||
                (c.error_a.find("session") != std::string::npos && c.error_b.find("auth") != std::string::npos)) {
                found = true;
                C(c.confidence >= 0.3);
                C(c.times >= 3);
            }
        }
        C(found);
    } OK

    // ═══════════════════════════════════════════════════════════
    //  Scenario 4: Normalization Consistency
    // ═══════════════════════════════════════════════════════════

    T("S4a: Normalization — IP grouping") {
        annie::Engine e;
        e.log(annie::ERROR, "timeout from 192.168.1.1");
        e.log(annie::ERROR, "timeout from 10.0.0.5");
        e.log(annie::ERROR, "timeout from 172.16.0.1");
        auto report = e.audit();
        C(report.top_errors.size() == 1);
        C(report.top_errors[0].count == 3);
    } OK

    T("S4b: Normalization — UUID grouping") {
        annie::Engine e;
        e.log(annie::ERROR, "user 550e8400-e29b-41d4-a716-446655440000 not found");
        e.log(annie::ERROR, "user 123e4567-e89b-12d3-a456-426614174000 not found");
        auto report = e.audit();
        C(report.top_errors.size() == 1);
    } OK

    T("S4c: Normalization — URL grouping") {
        annie::Engine e;
        e.log(annie::ERROR, "failed to fetch https://api.example.com/v1/users");
        e.log(annie::ERROR, "failed to fetch http://other.example.com/v2/items");
        auto report = e.audit();
        C(report.top_errors.size() == 1);
    } OK

    T("S4d: Normalization — path grouping") {
        annie::Engine e;
        e.log(annie::ERROR, "cannot read /var/log/app/error.log");
        e.log(annie::ERROR, "cannot read /usr/local/bin/myapp");
        auto report = e.audit();
        C(report.top_errors.size() == 1);
    } OK

    T("S4e: Normalization — port/number grouping") {
        annie::Engine e;
        e.log(annie::ERROR, "connection refused on port 54321");
        e.log(annie::ERROR, "connection refused on port 12345");
        auto report = e.audit();
        C(report.top_errors.size() == 1);
    } OK

    // ═══════════════════════════════════════════════════════════
    //  Scenario 5: Search and Filtering
    // ═══════════════════════════════════════════════════════════

    T("S5a: Search by text") {
        annie::Engine e;
        e.log(annie::INFO, "user login success", {{"user", "alice"}});
        e.log(annie::ERROR, "user login failed", {{"user", "bob"}});
        e.log(annie::INFO, "page loaded");
        e.log(annie::ERROR, "database connection lost");

        auto results = e.search("login", 3600);
        C(results.size() == 2);

        auto db_results = e.search("database", 3600);
        C(db_results.size() == 1);
    } OK

    T("S5b: Search by context key/value") {
        annie::Engine e;
        e.log(annie::ERROR, "timeout", {{"service", "auth"}, {"region", "us-east"}});
        e.log(annie::ERROR, "timeout", {{"service", "db"}, {"region", "us-west"}});
        e.log(annie::ERROR, "timeout", {{"service", "auth"}, {"region", "eu-west"}});

        auto results = e.search("service", "auth", 3600);
        C(results.size() == 2);

        auto region_results = e.search("region", "us-west", 3600);
        C(region_results.size() == 1);
    } OK

    T("S5c: Time-bounded search") {
        annie::Engine e;
        e.log(annie::INFO, "recent entry");
        auto found = e.search("recent entry", 10);
        C(found.size() == 1);
        auto not_found = e.search("nonexistent", 3600);
        C(not_found.size() == 0);
    } OK

    // ═══════════════════════════════════════════════════════════
    //  Scenario 6: Persistence Round-trip
    // ═══════════════════════════════════════════════════════════

    T("S6: Persistence round-trip — save/load") {
        const std::string path = "/tmp/anniewatch_e2e_persist.dat";

        annie::Engine e1;
        e1.log(annie::INFO, "request handled", {{"status", "200"}});
        e1.log(annie::ERROR, "db timeout", {{"host", "db-01"}, {"port", "5432"}});
        e1.log(annie::WARN, "slow query", {{"duration_ms", "1500"}});
        e1.log(annie::FATAL, "out of memory");
        e1.log(annie::DEBUG, "verbose trace data");

        C(e1.save(path));

        annie::Engine e2;
        C(e2.load(path));
        C(e2.total() == 5);
        C(e2.error_count() == 2); // ERROR + FATAL
        C(e2.warn_count() == 1);

        // Search still works on loaded data
        auto results = e2.search("db timeout", 86400);
        C(results.size() == 1);
        // Context preserved
        C(results[0].ctx.size() >= 1);

        auto ctx_results = e2.search("host", "db-01", 86400);
        C(ctx_results.size() == 1);

        std::remove(path.c_str());
    } OK

    // ═══════════════════════════════════════════════════════════
    //  Scenario 7: Config Customization
    // ═══════════════════════════════════════════════════════════

    T("S7: Config customization — small buffer evicts old entries") {
        annie::Config cfg;
        cfg.buffer_size = 50;
        annie::Engine e(cfg);

        for (int i = 0; i < 100; i++) {
            e.log(annie::INFO, "message " + std::to_string(i));
        }

        // Total counts all entries, but buffer only holds 50
        C(e.total() == 100);
        // Search for early entries should find nothing (evicted)
        auto early = e.search("message 0", 3600);
        C(early.empty());
        // Search for recent entries should work
        auto recent = e.search("message 99", 3600);
        C(recent.size() == 1);
    } OK

    // ═══════════════════════════════════════════════════════════
    //  Scenario 8: Edge Cases
    // ═══════════════════════════════════════════════════════════

    T("S8a: Empty engine — audit, health, search, errors, timeseries") {
        annie::Engine e;
        auto report = e.audit();
        C(report.total == 0);
        C(report.errors == 0);
        C(report.health >= 0 && report.health <= 100);

        C(e.health() >= 0 && e.health() <= 100);
        C(e.search("anything", 3600).empty());
        C(e.errors(600).empty());
        auto ts = e.timeseries(60, 3600);
        C(ts.empty());
    } OK

    T("S8b: timeseries(0,0) returns empty, no crash") {
        annie::Engine e;
        e.log(annie::INFO, "x");
        auto ts = e.timeseries(0, 0);
        C(ts.empty());
    } OK

    T("S8c: audit(0) and audit(-1) don't crash") {
        annie::Engine e;
        e.log(annie::ERROR, "test");
        auto r0 = e.audit(0);
        C(r0.total == 1);
        auto rn = e.audit(-1);
        C(rn.total == 1);
    } OK

    T("S8d: Very long message (1000+ chars)") {
        annie::Engine e;
        std::string longmsg(2000, 'A');
        e.log(annie::ERROR, longmsg);
        C(e.total() == 1);
        auto results = e.search("AAAA", 3600);
        C(results.size() == 1);
        C(results[0].message.size() == 2000);
    } OK

    T("S8e: Empty message") {
        annie::Engine e;
        e.log(annie::INFO, "");
        C(e.total() == 1);
    } OK

    T("S8f: Empty context") {
        annie::Engine e;
        e.log(annie::ERROR, "no context", {});
        C(e.total() == 1);
    } OK

    // ═══════════════════════════════════════════════════════════
    //  Scenario 9: Thread/Concurrent Safety
    // ═══════════════════════════════════════════════════════════

    T("S9: Concurrent reads and writes — no crashes, correct count") {
        annie::Engine e;
        const int n_writers = 8;
        const int n_per_writer = 500;
        std::vector<std::thread> threads;

        // Writers
        for (int t = 0; t < n_writers; t++) {
            threads.emplace_back([&e, t]() {
                for (int i = 0; i < n_per_writer; i++) {
                    if (i % 5 == 0)
                        e.log(annie::ERROR, "error from thread " + std::to_string(t));
                    else
                        e.log(annie::INFO, "info from thread " + std::to_string(t));
                }
            });
        }

        // Readers
        for (int t = 0; t < 4; t++) {
            threads.emplace_back([&e]() {
                for (int i = 0; i < 100; i++) {
                    (void)e.health();
                    (void)e.total();
                    (void)e.error_count();
                    (void)e.search("error", 3600);
                    (void)e.is_anomaly();
                }
            });
        }

        // Audit readers
        threads.emplace_back([&e]() {
            for (int i = 0; i < 20; i++) {
                (void)e.audit();
            }
        });

        for (auto& t : threads) t.join();

        C(e.total() == n_writers * n_per_writer);
    } OK

    // ═══════════════════════════════════════════════════════════
    //  Scenario 10: Timer
    // ═══════════════════════════════════════════════════════════

    T("S10a: Timer slow operation — WARN logged") {
        annie::reset();
        {
            annie::Timer t("slow_op_global", 10);
            std::this_thread::sleep_for(std::chrono::milliseconds(30));
            t.stop();
        }
        auto results = annie::search("slow_op_global", 3600);
        C(results.size() == 1);
        C(results[0].message.find("slow") != std::string::npos);
    } OK

    T("S10b: Timer fast operation — no WARN logged") {
        annie::reset();
        {
            annie::Timer t("fast_op", 5000);
            // completes instantly
            t.stop();
        }
        auto results = annie::search("fast_op", 3600);
        C(results.empty());
    } OK

    // ── Summary ─────────────────────────────────────

    std::cout << "\n  ──────────────────────────────────\n";
    std::cout << "  " << pass << "/" << run << " passed\n\n";
    return (pass == run) ? 0 : 1;
}
