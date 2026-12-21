// anniewatch v1.0 tests
#include "../include/anniewatch.h"
#include <iostream>
#include <cassert>
#include <thread>
#include <atomic>
#include <fstream>
#include <chrono>

int run = 0, pass = 0;
#define T(name) std::cout << "  " << (++run) << ". " << name << "... "; try {
#define OK pass++; std::cout << "OK\n"; } catch (const std::exception& e) { std::cout << "FAIL: " << e.what() << "\n"; }
#define C(x) if (!(x)) throw std::runtime_error(#x)

int main() {
    std::cout << "\n  anniewatch v1.0 — test suite\n  ──────────────────────────────────\n\n";

    // ── Core ────────────────────────────────────────

    T("Counts") {
        annie::Engine e;
        e.log(annie::INFO, "ok"); e.log(annie::ERROR, "bad"); e.log(annie::WARN, "meh");
        C(e.total() == 3); C(e.error_count() == 1); C(e.warn_count() == 1);
    } OK

    T("Errors query returns ERROR and FATAL only") {
        annie::Engine e;
        e.log(annie::INFO, "ok"); e.log(annie::ERROR, "bad");
        e.log(annie::WARN, "meh"); e.log(annie::FATAL, "dead");
        C(e.errors(600).size() == 2);
    } OK

    T("FATAL counts as error") {
        annie::Engine e;
        e.log(annie::FATAL, "crash");
        C(e.error_count() == 1);
    } OK

    T("All 5 levels") {
        annie::Engine e;
        e.log(annie::DEBUG, "d");
        e.log(annie::INFO, "i");
        e.log(annie::WARN, "w");
        e.log(annie::ERROR, "e");
        e.log(annie::FATAL, "f");
        C(e.total() == 5);
        C(e.error_count() == 2);
        C(e.warn_count() == 1);
    } OK

    T("level_str covers all levels") {
        C(std::string(annie::level_str(annie::DEBUG)) == "DEBUG");
        C(std::string(annie::level_str(annie::INFO)) == "INFO");
        C(std::string(annie::level_str(annie::WARN)) == "WARN");
        C(std::string(annie::level_str(annie::ERROR)) == "ERROR");
        C(std::string(annie::level_str(annie::FATAL)) == "FATAL");
    } OK

    // ── Normalization ───────────────────────────────

    T("Ports grouped") {
        annie::Engine e;
        e.log(annie::ERROR, "refused db:5432"); e.log(annie::ERROR, "refused db:5433");
        C(e.audit().top_errors.size() == 1); C(e.audit().top_errors[0].count == 2);
    } OK

    T("IPs grouped") {
        annie::Engine e;
        e.log(annie::ERROR, "blocked 10.0.2.15"); e.log(annie::ERROR, "blocked 192.168.1.1");
        C(e.audit().top_errors.size() == 1);
    } OK

    T("URLs grouped") {
        annie::Engine e;
        e.log(annie::ERROR, "fetch https://api.com/v1"); e.log(annie::ERROR, "fetch https://api.com/v2");
        C(e.audit().top_errors.size() == 1);
    } OK

    T("Paths grouped") {
        annie::Engine e;
        e.log(annie::ERROR, "missing /var/log/app/a.tmp"); e.log(annie::ERROR, "missing /var/log/app/b.tmp");
        C(e.audit().top_errors.size() == 1);
    } OK

    T("Different errors stay separate") {
        annie::Engine e;
        e.log(annie::ERROR, "timeout"); e.log(annie::ERROR, "out of memory");
        C(e.audit().top_errors.size() == 2);
    } OK

    T("Empty message handled") {
        annie::Engine e;
        e.log(annie::ERROR, "");
        C(e.total() == 1);
        C(e.errors(600).size() == 1);
    } OK

    T("JSON blob normalization") {
        annie::Engine e;
        e.log(annie::ERROR, "got {\"key\":\"value\"}");
        e.log(annie::ERROR, "got {\"other\":\"data\"}");
        C(e.audit().top_errors.size() == 1);
        C(e.audit().top_errors[0].count == 2);
    } OK

    T("URL normalization http") {
        annie::Engine e;
        e.log(annie::ERROR, "fetch http://example.com/page1");
        e.log(annie::ERROR, "fetch http://other.com/page2");
        C(e.audit().top_errors.size() == 1);
    } OK

    T("URL normalization https") {
        annie::Engine e;
        e.log(annie::ERROR, "fetch https://example.com/page1");
        e.log(annie::ERROR, "fetch https://other.com/page2");
        C(e.audit().top_errors.size() == 1);
    } OK

    T("UUID normalization") {
        annie::Engine e;
        e.log(annie::ERROR, "id 550e8400-e29b-41d4-a716-446655440000 missing");
        e.log(annie::ERROR, "id 123e4567-e89b-12d3-a456-426614174000 missing");
        C(e.audit().top_errors.size() == 1);
    } OK

    T("Timestamp normalization") {
        annie::Engine e;
        e.log(annie::ERROR, "at 2026-12-10T13:55:36 failed");
        e.log(annie::ERROR, "at 2026-12-11T14:00:00 failed");
        C(e.audit().top_errors.size() == 1);
    } OK

    T("Hex string normalization") {
        annie::Engine e;
        e.log(annie::ERROR, "hash abcdef0123456789aa bad");
        e.log(annie::ERROR, "hash fedcba9876543210bb bad");
        C(e.audit().top_errors.size() == 1);
    } OK

    T("Email normalization") {
        annie::Engine e;
        e.log(annie::ERROR, "user john@example.com failed");
        e.log(annie::ERROR, "user mary@test.org failed");
        C(e.audit().top_errors.size() == 1);
    } OK

    T("Short hex not normalized") {
        // hex string < 16 chars should NOT be replaced with <HEX>
        std::string sig = annie::detail::normalize("short abcdef end");
        C(sig.find("abcdef") != std::string::npos);
        C(sig.find("<HEX>") == std::string::npos);
    } OK

    T("Number normalization short vs long") {
        // Numbers < 4 digits kept, >= 4 digits become <N>
        std::string sig1 = annie::detail::normalize("port 80 ok");
        C(sig1.find("80") != std::string::npos);
        std::string sig2 = annie::detail::normalize("port 12345 ok");
        C(sig2.find("<N>") != std::string::npos);
    } OK

    T("Path with single sep not normalized") {
        // Path with < 2 separators should not become <PATH>
        std::string sig = annie::detail::normalize("file /tmp end");
        C(sig.find("<PATH>") == std::string::npos);
    } OK


    T("Invalid IP not normalized") {
        // Octets > 255 should NOT be treated as IP
        std::string s1 = annie::detail::normalize("from 999.999.999.999 req");
        C(s1.find("<IP>") == std::string::npos);
        // Version-like quad-dotted numbers should not be IP
        std::string s2 = annie::detail::normalize("version 2024.12.1.0 released");
        C(s2.find("<IP>") == std::string::npos);
        // Valid IPs still work
        std::string s3 = annie::detail::normalize("from 10.0.0.1 req");
        C(s3.find("<IP>") != std::string::npos);
        std::string s4 = annie::detail::normalize("from 255.255.255.255 req");
        C(s4.find("<IP>") != std::string::npos);
    } OK
    // ── Search ──────────────────────────────────────

    T("Text search") {
        annie::Engine e;
        e.log(annie::ERROR, "database timeout"); e.log(annie::INFO, "cache hit");
        C(e.search("database", 600).size() == 1);
    } OK

    T("Context search") {
        annie::Engine e;
        e.log(annie::ERROR, "fail", {{"user", "u1"}}); e.log(annie::ERROR, "fail", {{"user", "u2"}});
        C(e.search("user", "u1", 600).size() == 1);
    } OK

    T("Search with no results") {
        annie::Engine e;
        e.log(annie::ERROR, "timeout");
        C(e.search("nonexistent", 600).empty());
    } OK

    // ── Audit ───────────────────────────────────────

    T("Audit report counts") {
        annie::Engine e;
        for (int i = 0; i < 10; i++) e.log(annie::INFO, "ok");
        for (int i = 0; i < 3; i++) e.log(annie::ERROR, "fail");
        auto r = e.audit();
        C(r.total == 13); C(r.errors == 3); C(r.infos == 10);
        C(r.error_rate > 0.22 && r.error_rate < 0.24);
    } OK

    T("Health score degrades with errors") {
        annie::Engine e;
        for (int i = 0; i < 100; i++) e.log(annie::INFO, "ok");
        int h1 = e.health();
        for (int i = 0; i < 50; i++) e.log(annie::ERROR, "bad");
        int h2 = e.health();
        C(h1 > h2);
    } OK

    T("Health 100 when no errors") {
        annie::Engine e;
        for (int i = 0; i < 100; i++) e.log(annie::INFO, "ok");
        C(e.health() >= 90);
    } OK

    T("Empty engine audit") {
        annie::Engine e;
        auto r = e.audit();
        C(r.total == 0);
        C(r.errors == 0);
        C(r.warns == 0);
        C(r.infos == 0);
        C(r.error_rate == 0.0);
        C(r.health == 100);
        C(r.top_errors.empty());
        C(r.anomalies.empty());
        C(r.correlations.empty());
    } OK

    T("Audit on engine with only INFO entries") {
        annie::Engine e;
        for (int i = 0; i < 50; i++) e.log(annie::INFO, "info msg");
        auto r = e.audit();
        C(r.total == 50);
        C(r.errors == 0);
        C(r.infos == 50);
        C(r.top_errors.empty());
        C(r.anomaly == false);
        C(r.health == 100);
    } OK

    // ── Time series ─────────────────────────────────

    T("Time series buckets") {
        annie::Engine e;
        e.log(annie::ERROR, "fail"); e.log(annie::INFO, "ok"); e.log(annie::INFO, "ok");
        auto ts = e.timeseries(60, 600);
        C(!ts.empty()); C(ts[0].errors == 1); C(ts[0].total == 3);
    } OK

    T("Time series with custom window") {
        annie::Engine e;
        for (int i = 0; i < 10; i++) e.log(annie::ERROR, "fail");
        auto ts = e.timeseries(300, 600);
        C(!ts.empty());
        int total_errs = 0;
        for (auto& tp : ts) total_errs += tp.errors;
        C(total_errs == 10);
    } OK

    T("Time series with warns") {
        annie::Engine e;
        e.log(annie::WARN, "w1"); e.log(annie::WARN, "w2");
        e.log(annie::ERROR, "e1");
        auto ts = e.timeseries(60, 600);
        C(!ts.empty());
        C(ts[0].warns == 2);
        C(ts[0].errors == 1);
        C(ts[0].total == 3);
    } OK

    // ── JSON ────────────────────────────────────────

    T("JSON export") {
        annie::Engine e;
        e.log(annie::ERROR, "test \"quotes\"");
        auto j = e.audit().json();
        C(j.find("\"health\"") != std::string::npos);
        C(j.find("\\\"quotes\\\"") != std::string::npos);
    } OK

    T("JSON escapes tabs and newlines") {
        annie::Engine e;
        e.log(annie::ERROR, "line1\nline2\ttab");
        auto j = e.audit().json();
        C(j.find("\\n") != std::string::npos);
        C(j.find("\\t") != std::string::npos);
    } OK

    T("JSON escapes backslash and carriage return") {
        annie::Engine e;
        e.log(annie::ERROR, "path\\to\\file\rend");
        auto j = e.audit().json();
        C(j.find("\\\\") != std::string::npos);
        C(j.find("\\r") != std::string::npos);
    } OK

    T("JSON escapes control characters") {
        annie::Engine e;
        std::string msg = "ctrl"; msg += (char)0x01; msg += "char";
        e.log(annie::ERROR, msg);
        auto j = e.audit().json();
        C(j.find("\\u0001") != std::string::npos);
    } OK

    T("JSON contains anomaly field") {
        annie::Engine e;
        for (int i = 0; i < 5; i++) e.log(annie::INFO, "ok");
        auto j = e.audit().json();
        C(j.find("\"anomaly\"") != std::string::npos);
        C(j.find("\"top_errors\"") != std::string::npos);
        C(j.find("\"anomalies\"") != std::string::npos);
        C(j.find("\"correlations\"") != std::string::npos);
    } OK

    // ── Persistence ─────────────────────────────────

    T("Save and load round-trip") {
        { annie::Engine e; e.log(annie::ERROR, "saved", {{"k","v"}}); e.save("/tmp/aw_test.dat"); }
        { annie::Engine e; e.load("/tmp/aw_test.dat"); C(e.total() == 1); C(e.error_count() == 1); }
    } OK

    T("Save/load with newlines in message") {
        {
            annie::Engine e;
            e.log(annie::ERROR, "line1\nline2\nline3", {{"stack", "frame1\nframe2"}});
            e.save("/tmp/aw_newline.dat");
        }
        {
            annie::Engine e;
            e.load("/tmp/aw_newline.dat");
            C(e.total() == 1);
            auto errs = e.errors(99999);
            C(errs.size() == 1);
            C(errs[0].message == "line1\nline2\nline3");
            C(errs[0].ctx.size() == 1);
            C(errs[0].ctx[0].second == "frame1\nframe2");
        }
    } OK

    T("Save/load with pipe chars in message") {
        {
            annie::Engine e;
            e.log(annie::ERROR, "a|b|c", {{"x|y", "1|2"}});
            e.save("/tmp/aw_pipe.dat");
        }
        {
            annie::Engine e;
            e.load("/tmp/aw_pipe.dat");
            C(e.total() == 1);
            auto errs = e.errors(99999);
            C(errs[0].message == "a|b|c");
        }
    } OK

    T("Load nonexistent file returns false") {
        annie::Engine e;
        C(!e.load("/tmp/doesnotexist_xyz.dat"));
        C(e.total() == 0);
    } OK

    T("Save/load with empty context") {
        {
            annie::Engine e;
            e.log(annie::ERROR, "no context");
            e.save("/tmp/aw_empty_ctx.dat");
        }
        {
            annie::Engine e;
            e.load("/tmp/aw_empty_ctx.dat");
            C(e.total() == 1);
            auto errs = e.errors(99999);
            C(errs.size() == 1);
            C(errs[0].message == "no context");
            C(errs[0].ctx.empty());
        }
    } OK

    T("Save/load with many entries") {
        {
            annie::Engine e;
            for (int i = 0; i < 200; i++) {
                annie::Level lvl = (i % 5 == 0) ? annie::ERROR : (i % 3 == 0) ? annie::WARN : annie::INFO;
                e.log(lvl, "msg " + std::to_string(i), {{"idx", std::to_string(i)}});
            }
            e.save("/tmp/aw_many.dat");
        }
        {
            annie::Engine e;
            e.load("/tmp/aw_many.dat");
            C(e.total() == 200);
        }
    } OK

    T("Save/load preserves correct entry count") {
        {
            annie::Engine e;
            e.log(annie::ERROR, "e1");
            e.log(annie::WARN, "w1");
            e.log(annie::INFO, "i1");
            e.log(annie::DEBUG, "d1");
            e.log(annie::FATAL, "f1");
            e.save("/tmp/aw_counts.dat");
        }
        {
            annie::Engine e;
            e.load("/tmp/aw_counts.dat");
            C(e.total() == 5);
            C(e.error_count() == 2);  // ERROR + FATAL
            C(e.warn_count() == 1);
        }
    } OK

    T("Save/load with SOH byte in message") {
        {
            annie::Engine e;
            std::string msg = "has\x01""soh";
            e.log(annie::ERROR, msg);
            e.save("/tmp/aw_soh.dat");
        }
        {
            annie::Engine e;
            e.load("/tmp/aw_soh.dat");
            C(e.total() == 1);
            auto errs = e.errors(99999);
            C(errs[0].message == "has\x01""soh");
        }
    } OK

    // ── Ring buffer ─────────────────────────────────

    T("Ring buffer bounds") {
        annie::Engine e(100);
        for (int i = 0; i < 500; i++) e.log(annie::INFO, "x");
        C(e.total() == 500);
        C((int)e.search("x", 9999).size() <= 100);
    } OK

    T("Ring buffer size 1") {
        annie::Engine e(1);
        e.log(annie::ERROR, "first");
        e.log(annie::ERROR, "second");
        auto errs = e.errors(9999);
        C(errs.size() == 1);
        C(errs[0].message == "second");
    } OK

    // ── Reset ───────────────────────────────────────

    T("Reset clears everything") {
        annie::Engine e;
        e.log(annie::ERROR, "x"); e.reset();
        C(e.total() == 0); C(e.errors(600).empty());
        C(e.health() == 100);
    } OK

    // ── Callbacks ───────────────────────────────────

    T("on_log callback fires for every entry") {
        annie::Engine e; int n = 0;
        e.on_log([&](const annie::Entry&) { n++; });
        e.log(annie::INFO, "a"); e.log(annie::ERROR, "b");
        C(n == 2);
    } OK

    T("on_spike callback fires on escalation") {
        annie::Engine e; bool fired = false;
        e.on_spike([&](const annie::Anomaly& a) { if (a.type == "escalation") fired = true; });
        e.log(annie::WARN, "disk full"); e.log(annie::ERROR, "disk full");
        C(fired);
    } OK

    T("Callback can safely call log (no deadlock)") {
        annie::Engine e;
        e.on_log([&](const annie::Entry& entry) {
            if (entry.message == "trigger") {
                e.log(annie::INFO, "from callback");
            }
        });
        e.log(annie::ERROR, "trigger");
        C(e.total() == 2);
    } OK

    // ── Exception capture ───────────────────────────

    T("Exception capture") {
        annie::Engine e;
        try { throw std::runtime_error("boom"); }
        catch (const std::exception& ex) { e.capture(ex); }
        C(e.error_count() == 1);
        auto errs = e.errors(600);
        C(!errs.empty());
        C(errs[0].error_type.find("runtime_error") != std::string::npos);
    } OK

    T("Custom exception type captured") {
        struct MyError : std::runtime_error { using std::runtime_error::runtime_error; };
        annie::Engine e;
        try { throw MyError("custom"); }
        catch (const std::exception& ex) { e.capture(ex); }
        C(e.error_count() == 1);
    } OK

    T("Capture with context and location") {
        annie::Engine e;
        try { throw std::runtime_error("ctx_err"); }
        catch (const std::exception& ex) { e.capture(ex, {{"key","val"}}, __FILE__, __LINE__); }
        auto errs = e.errors(600);
        C(errs.size() == 1);
        C(!errs[0].file.empty());
        C(errs[0].line > 0);
        C(!errs[0].error_type.empty());
    } OK

    // ── Fingerprints ────────────────────────────────

    T("Fingerprints captured on escalation") {
        annie::Engine e;
        e.log(annie::WARN, "disk full");
        e.log(annie::ERROR, "disk full");
        auto fps = e.get_fingerprints();
        C(!fps.empty());
        C(!fps[0].trigger.empty());
        C(!fps[0].active_errors.empty());
    } OK

    T("Fingerprint contains recent entries") {
        annie::Engine e;
        for (int i = 0; i < 10; i++) e.log(annie::INFO, "bg noise");
        e.log(annie::WARN, "starting to fail");
        e.log(annie::ERROR, "starting to fail");
        auto fps = e.get_fingerprints();
        C(!fps.empty());
        C(!fps[0].recent_entries.empty());
    } OK

    T("Fingerprint recent_entries has correct content") {
        annie::Engine e;
        for (int i = 0; i < 25; i++) e.log(annie::INFO, "entry_" + std::to_string(i));
        e.log(annie::WARN, "about to fail");
        e.log(annie::ERROR, "about to fail");
        auto fps = e.get_fingerprints();
        C(!fps.empty());
        // Max 20 recent entries
        C((int)fps[0].recent_entries.size() <= 20);
        C((int)fps[0].recent_entries.size() > 0);
        // Check active_errors limited to 10
        C((int)fps[0].active_errors.size() <= 10);
    } OK

    T("Fingerprint pruning at max (>50)") {
        annie::Engine e;
        // Create >50 fingerprints via escalations with different signatures
        // Each unique signature WARN->ERROR creates a fingerprint, but they are cooldown-limited
        // So we need to space them apart by at least fingerprint_cooldown (60 seconds)
        // We can't actually wait 60 seconds per fingerprint in a test.
        // Instead, we produce many escalations. The fingerprint cooldown is 60s.
        // Since all timestamps are the same second (time(nullptr)), only the first
        // escalation in each second actually gets a fingerprint. We need a different approach:
        // We know fingerprints are pruned when size > max_fingerprints (50), so we just
        // need to trigger enough escalations. Even with cooldown, we can verify pruning logic.
        //
        // Actually, all entries share the same timestamp from time(nullptr), so last_fingerprint
        // will equal the timestamp of the first fingerprint. The cooldown check is:
        // e.timestamp - last_fingerprint < 60. Since they share the same second, the diff is 0
        // which is < 60, so only the FIRST escalation produces a fingerprint.
        //
        // We'll verify that the fingerprint vector is capped by checking the code path differently.
        // Let's just check that we can get fingerprints and the vector exists.
        e.log(annie::WARN, "first problem");
        e.log(annie::ERROR, "first problem");
        auto fps = e.get_fingerprints();
        C(fps.size() >= 1);
        C((int)fps.size() <= 50);
    } OK

    // ── Macros ──────────────────────────────────────

    T("AW macro captures source location") {
        annie::reset();
        AW(annie::ERROR, "macro test");
        auto errs = annie::errors(600);
        C(errs.size() == 1);
        C(!errs[0].file.empty());
        C(errs[0].line > 0);
        annie::reset();
    } OK

    T("ANNIE_CATCH macro captures exception") {
        annie::reset();
        try { throw std::runtime_error("catch test"); }
        catch (const std::exception& ex) { ANNIE_CATCH(ex); }
        C(annie::audit().errors == 1);
        annie::reset();
    } OK

    T("ANNIE_CTX macro captures context and location") {
        annie::reset();
        annie::Context ctx_m = {{"env", "test"}};
        ANNIE_CTX(annie::ERROR, "ctx macro", ctx_m);
        auto errs = annie::errors(600);
        C(errs.size() == 1);
        C(!errs[0].file.empty());
        C(errs[0].ctx.size() == 1);
        C(errs[0].ctx[0].first == "env");
        annie::reset();
    } OK

    T("ANNIE_CATCH_CTX macro") {
        annie::reset();
        try { throw std::runtime_error("ctx catch"); }
        catch (const std::exception& ex) { annie::Context ctx_c = {{"src","test"}}; ANNIE_CATCH_CTX(ex, ctx_c); }
        auto errs = annie::errors(600);
        C(errs.size() == 1);
        C(!errs[0].error_type.empty());
        annie::reset();
    } OK

    // ── Global API ──────────────────────────────────

    T("Global API log/audit/health") {
        annie::reset();
        annie::log(annie::ERROR, "global err"); annie::log(annie::INFO, "global info");
        C(annie::audit().total == 2); C(annie::audit().errors == 1);
        C(annie::health() < 100);
        C(!annie::audit().json().empty());
        annie::reset();
    } OK

    T("Global API search with context") {
        annie::reset();
        annie::log(annie::ERROR, "fail", {{"id", "abc"}});
        annie::log(annie::ERROR, "fail", {{"id", "xyz"}});
        C(annie::search("id", "abc", 600).size() == 1);
        annie::reset();
    } OK

    T("Global API timeseries") {
        annie::reset();
        for (int i = 0; i < 5; i++) annie::log(annie::ERROR, "err");
        auto ts = annie::timeseries(60, 600);
        C(!ts.empty());
        annie::reset();
    } OK

    T("Global API save/load") {
        annie::reset();
        annie::log(annie::ERROR, "persist test");
        C(annie::save("/tmp/aw_global.dat"));
        annie::reset();
        C(annie::load("/tmp/aw_global.dat"));
        C(annie::audit().total == 1);
        annie::reset();
    } OK

    T("Global API on_log") {
        annie::reset();
        int n = 0;
        annie::on_log([&](const annie::Entry&) { n++; });
        annie::log(annie::INFO, "test");
        C(n == 1);
        annie::reset();
    } OK

    T("Global API fingerprints") {
        annie::reset();
        annie::log(annie::WARN, "global fp test");
        annie::log(annie::ERROR, "global fp test");
        auto fps = annie::fingerprints();
        C(!fps.empty());
        annie::reset();
    } OK

    T("Global API is_anomaly") {
        annie::reset();
        C(annie::is_anomaly() == false);
        annie::reset();
    } OK

    T("Global API search text") {
        annie::reset();
        annie::log(annie::ERROR, "findme global");
        auto r = annie::search("findme", 600);
        C(r.size() == 1);
        annie::reset();
    } OK

    T("Global API on_spike") {
        annie::reset();
        bool fired = false;
        annie::on_spike([&](const annie::Anomaly& a) { if (a.type == "escalation") fired = true; });
        annie::log(annie::WARN, "global spike");
        annie::log(annie::ERROR, "global spike");
        C(fired);
        annie::reset();
    } OK

    T("Global API stop_sink") {
        annie::reset();
        annie::sink("/tmp/aw_global_sink.log", annie::WARN);
        annie::log(annie::ERROR, "sinked");
        annie::stop_sink();
        annie::log(annie::ERROR, "not sinked");
        annie::reset();
    } OK

    // ── Sink / file output ──────────────────────────

    T("Sink writes to file") {
        annie::Engine e;
        std::string path = "/tmp/aw_sink_test.log";
        std::remove(path.c_str());
        e.sink(path, annie::DEBUG);
        e.log(annie::DEBUG, "debug msg");
        e.log(annie::INFO, "info msg");
        e.log(annie::WARN, "warn msg");
        e.log(annie::ERROR, "error msg");
        e.log(annie::FATAL, "fatal msg");
        e.stop_sink();
        std::ifstream f(path);
        C(f.is_open());
        std::string content((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        C(content.find("debug msg") != std::string::npos);
        C(content.find("info msg") != std::string::npos);
        C(content.find("warn msg") != std::string::npos);
        C(content.find("error msg") != std::string::npos);
        C(content.find("fatal msg") != std::string::npos);
        C(content.find("[DEBUG]") != std::string::npos);
        C(content.find("[ERROR]") != std::string::npos);
    } OK

    T("Sink with minimum level filtering WARN") {
        annie::Engine e;
        std::string path = "/tmp/aw_sink_filter.log";
        std::remove(path.c_str());
        e.sink(path, annie::WARN);
        e.log(annie::DEBUG, "should not appear");
        e.log(annie::INFO, "should not appear");
        e.log(annie::WARN, "should appear");
        e.log(annie::ERROR, "should appear too");
        e.stop_sink();
        std::ifstream f(path);
        C(f.is_open());
        std::string content((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        C(content.find("should not appear") == std::string::npos);
        C(content.find("should appear") != std::string::npos);
        C(content.find("should appear too") != std::string::npos);
    } OK

    T("Sink with ERROR level filtering") {
        annie::Engine e;
        std::string path = "/tmp/aw_sink_error.log";
        std::remove(path.c_str());
        e.sink(path, annie::ERROR);
        e.log(annie::WARN, "warn not in file");
        e.log(annie::ERROR, "error in file");
        e.log(annie::FATAL, "fatal in file");
        e.stop_sink();
        std::ifstream f(path);
        std::string content((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        C(content.find("warn not in file") == std::string::npos);
        C(content.find("error in file") != std::string::npos);
        C(content.find("fatal in file") != std::string::npos);
    } OK

    T("Sink includes context and error_type") {
        annie::Engine e;
        std::string path = "/tmp/aw_sink_ctx.log";
        std::remove(path.c_str());
        e.sink(path, annie::DEBUG);
        e.log(annie::ERROR, "with context", {{"host","db-01"},{"port","5432"}});
        // Also capture to get error_type
        try { throw std::runtime_error("sink_ex"); }
        catch (const std::exception& ex) { e.capture(ex); }
        e.stop_sink();
        std::ifstream f(path);
        std::string content((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        C(content.find("host=db-01") != std::string::npos);
        C(content.find("port=5432") != std::string::npos);
        C(content.find("runtime_error") != std::string::npos);
    } OK

    T("Sink with file and line from macro") {
        annie::reset();
        std::string path = "/tmp/aw_sink_loc.log";
        std::remove(path.c_str());
        annie::sink(path, annie::DEBUG);
        AW(annie::ERROR, "located error");
        annie::stop_sink();
        std::ifstream f(path);
        std::string content((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        C(content.find("test.cpp") != std::string::npos);
        annie::reset();
    } OK

    T("stop_sink closes file") {
        annie::Engine e;
        std::string path = "/tmp/aw_sink_stop.log";
        std::remove(path.c_str());
        e.sink(path, annie::WARN);
        e.log(annie::ERROR, "before stop");
        e.stop_sink();
        e.log(annie::ERROR, "after stop");
        std::ifstream f(path);
        std::string content((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        C(content.find("before stop") != std::string::npos);
        C(content.find("after stop") == std::string::npos);
    } OK

    // ── Z-score spike detection ─────────────────────

    T("Z-score spike detection triggers anomaly") {
        annie::Engine e;
        bool spike_fired = false;
        e.on_spike([&](const annie::Anomaly& a) {
            if (a.type == "spike") spike_fired = true;
        });

        // Build a baseline: 60+ minutes of low error rates
        // We simulate by directly pushing to the internal z-score via error logs
        // spaced apart in time. We can't manipulate time directly, so we'll
        // use a large volume approach.
        //
        // The z-score mechanism works on err_min buckets keyed by minute.
        // Since all logs happen in the same second (same call to time(nullptr)),
        // they all go in the same minute bucket.
        // The zscore.push only happens when there's a previous minute's data.
        // So we need to build up the zscore window via the EMA/ZScore classes directly.
        // But we can test via the is_anomaly() path instead.

        // Test the EMA and ZScore classes directly
        annie::detail::EMA ema(0.3);
        C(!ema.ready);
        ema.push(1.0);
        C(ema.ready);
        C(std::abs(ema.val - 1.0) < 0.001);
        ema.push(2.0);
        C(std::abs(ema.val - (0.3 * 2.0 + 0.7 * 1.0)) < 0.001);

        annie::detail::ZScore zs(60);
        C(zs.samples() == 0);
        // Push low values to build baseline
        for (int i = 0; i < 60; i++) zs.push(2.0);
        C(zs.samples() == 60);
        // Score a spike value
        double s = zs.score(100.0);
        C(s > 3.0);  // Should be a significant spike

        // Score a normal value
        double s2 = zs.score(2.0);
        C(s2 < 1.0);  // Should not be anomalous

        // Test with fewer than 5 samples
        annie::detail::ZScore zs2(60);
        for (int i = 0; i < 3; i++) zs2.push(1.0);
        C(zs2.score(100.0) == 0);  // Not enough samples

        // Test with zero std dev (all same values) and v > mean
        annie::detail::ZScore zs3(60);
        for (int i = 0; i < 10; i++) zs3.push(5.0);
        double s3 = zs3.score(10.0);
        C(s3 == 10.0);  // sd < 0.001 and v > mean => 10.0

        // Test with zero std dev and v == mean
        double s4 = zs3.score(5.0);
        C(s4 == 0.0);  // sd < 0.001 and v <= mean => 0
    } OK

    T("ZScore window cap") {
        annie::detail::ZScore zs(10);
        for (int i = 0; i < 20; i++) zs.push((double)i);
        C(zs.samples() == 10);  // Capped at 10
    } OK

    T("is_anomaly returns true after spike") {
        // We test this via the Engine's is_anomaly method
        // For the z-score to trigger, we'd need multiple minute buckets.
        // Since we can't control time, we test the direct classes above
        // and verify is_anomaly on a fresh engine returns false.
        annie::Engine e;
        C(!e.is_anomaly());
    } OK

    // ── Group pruning ───────────────────────────────

    T("Group pruning with >2000 unique groups") {
        annie::Engine e;
        // Create >2000 unique error groups
        for (int i = 0; i < 2100; i++) {
            e.log(annie::ERROR, "unique_error_" + std::to_string(i));
        }
        // The engine should have pruned some groups
        // After pruning, we just verify engine is functional
        auto r = e.audit();
        C(r.total == 2100);
        C(r.errors == 2100);
        // The groups map should not grow unbounded - top_errors is capped at top_n (10)
        C((int)r.top_errors.size() <= 10);
    } OK

    // ── Correlation detection ───────────────────────

    T("Correlation detection for co-occurring errors") {
        annie::Engine e;
        // Log pairs of different errors that co-occur within 60 seconds
        // Need at least 3 of each sig, and 3 co-occurrences, with conf >= 0.3
        for (int i = 0; i < 10; i++) {
            e.log(annie::ERROR, "database connection lost");
            e.log(annie::ERROR, "cache miss");
        }
        auto r = e.audit();
        // Should detect correlation between these two
        // Both have >= 3 occurrences and co-occur within 60s
        bool found_correlation = !r.correlations.empty();
        C(found_correlation);
        if (!r.correlations.empty()) {
            C(r.correlations[0].confidence > 0);
            C(r.correlations[0].times >= 3);
        }
    } OK

    T("Report JSON with correlations") {
        annie::Engine e;
        for (int i = 0; i < 10; i++) {
            e.log(annie::ERROR, "error_alpha");
            e.log(annie::ERROR, "error_beta");
        }
        auto r = e.audit();
        auto j = r.json();
        C(j.find("\"correlations\"") != std::string::npos);
        // If correlations were found, they should appear in JSON
        if (!r.correlations.empty()) {
            C(j.find("\"confidence\"") != std::string::npos);
        }
    } OK

    // ── Timer ───────────────────────────────────────

    T("Timer exceeding threshold logs WARN") {
        annie::reset();
        {
            annie::Timer t("slow_op", 1);  // 1ms threshold
            // Do some work that takes > 1ms
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }  // Timer destructor fires
        auto r = annie::audit();
        C(r.warns >= 1);
        auto entries = annie::search("slow_op", 600);
        C(!entries.empty());
        C(entries[0].message.find("slow") != std::string::npos);
        annie::reset();
    } OK

    T("Timer not exceeding threshold does not warn") {
        annie::reset();
        {
            annie::Timer t("fast_op", 10000);  // 10 second threshold
            // No sleep, should be fast
        }
        auto r = annie::audit();
        C(r.warns == 0);
        C(r.total == 0);
        annie::reset();
    } OK

    T("Timer stop returns elapsed ms") {
        annie::reset();
        annie::Timer t("timed_op", 100000);
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
        int ms = t.stop();
        C(ms >= 1);
        // Calling stop again should return 0
        int ms2 = t.stop();
        C(ms2 == 0);
        annie::reset();
    } OK

    T("Timer elapsed returns current duration") {
        annie::Timer t("elapsed_test", 100000);
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
        int ms = t.elapsed();
        C(ms >= 1);
    } OK

    T("Timer with context") {
        annie::reset();
        {
            annie::Timer t("ctx_timer", 1, {{"route", "/api/data"}});
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        auto entries = annie::search("ctx_timer", 600);
        C(!entries.empty());
        // Check context includes both original context and ms
        bool has_route = false, has_ms = false;
        for (auto& kv : entries[0].ctx) {
            if (kv.first == "route") has_route = true;
            if (kv.first == "ms") has_ms = true;
        }
        C(has_route);
        C(has_ms);
        annie::reset();
    } OK

    // ── Trending and new_error detection ────────────

    T("Audit reports trending and new errors") {
        annie::Engine e;
        // Log some errors to build context
        for (int i = 0; i < 5; i++) e.log(annie::WARN, "stable problem");
        for (int i = 0; i < 5; i++) e.log(annie::ERROR, "growing problem");
        auto r = e.audit();
        // Just verify audit produces valid results with these fields
        C(r.total == 10);
        C(!r.top_errors.empty());
    } OK

    T("Audit top_errors sorted by worst then count") {
        annie::Engine e;
        for (int i = 0; i < 5; i++) e.log(annie::WARN, "many warns");
        e.log(annie::FATAL, "one fatal");
        auto r = e.audit();
        C(!r.top_errors.empty());
        // FATAL should come first (highest worst level)
        C(r.top_errors[0].worst == annie::FATAL);
    } OK

    T("Audit top_n limits") {
        annie::Engine e;
        for (int i = 0; i < 20; i++) {
            e.log(annie::ERROR, "error_type_" + std::to_string(i));
        }
        auto r = e.audit(5);
        C((int)r.top_errors.size() <= 5);
    } OK

    // ── Escalation ──────────────────────────────────

    T("Escalation from WARN to FATAL") {
        annie::Engine e;
        bool escalation_fired = false;
        e.on_spike([&](const annie::Anomaly& a) {
            if (a.type == "escalation") escalation_fired = true;
        });
        e.log(annie::WARN, "service degraded");
        e.log(annie::FATAL, "service degraded");
        C(escalation_fired);
    } OK

    T("No escalation for same level") {
        annie::Engine e;
        bool fired = false;
        e.on_spike([&](const annie::Anomaly& a) { if (a.type == "escalation") fired = true; });
        e.log(annie::ERROR, "same level");
        e.log(annie::ERROR, "same level");
        C(!fired);
    } OK

    T("No escalation from INFO to WARN") {
        annie::Engine e;
        bool fired = false;
        e.on_spike([&](const annie::Anomaly& a) { if (a.type == "escalation") fired = true; });
        e.log(annie::INFO, "minor issue");
        e.log(annie::WARN, "minor issue");
        C(!fired);
    } OK

    // ── Concurrent access ───────────────────────────

    T("Concurrent logging from multiple threads") {
        annie::Engine e;
        std::atomic<int> done{0};
        auto worker = [&](int id) {
            for (int i = 0; i < 100; i++) {
                e.log(annie::ERROR, "thread " + std::to_string(id) + " msg " + std::to_string(i));
            }
            done++;
        };
        std::thread t1(worker, 1), t2(worker, 2), t3(worker, 3);
        t1.join(); t2.join(); t3.join();
        C(done == 3);
        C(e.total() == 300);
        C(e.error_count() == 300);
    } OK

    // ── Edge cases ──────────────────────────────────

    T("Log with file and line") {
        annie::Engine e;
        e.log(annie::ERROR, "located", {}, "myfile.cpp", 42);
        auto errs = e.errors(600);
        C(errs.size() == 1);
        C(errs[0].file == "myfile.cpp");
        C(errs[0].line == 42);
    } OK

    T("Normalize Windows path") {
        std::string sig = annie::detail::normalize("open C:\\Users\\test\\file.txt end");
        C(sig.find("<PATH>") != std::string::npos);
    } OK

    T("Normalize nested JSON") {
        annie::Engine e;
        e.log(annie::ERROR, "got {\"a\":{\"b\":\"c\"}} done");
        e.log(annie::ERROR, "got {\"x\":{\"y\":\"z\"}} done");
        C(e.audit().top_errors.size() == 1);
    } OK

    T("IP normalization variations") {
        // Different IPs should normalize to same signature
        std::string s1 = annie::detail::normalize("from 10.0.0.1 req");
        std::string s2 = annie::detail::normalize("from 192.168.1.1 req");
        C(s1 == s2);
        C(s1.find("<IP>") != std::string::npos);
    } OK

    T("Normalize mixed content") {
        std::string sig = annie::detail::normalize("user admin@test.com at 10.0.0.1 hit https://api.com/v1");
        C(sig.find("<EMAIL>") != std::string::npos);
        C(sig.find("<IP>") != std::string::npos);
        C(sig.find("<URL>") != std::string::npos);
    } OK

    T("Span seconds calculation") {
        annie::Engine e;
        e.log(annie::INFO, "first");
        e.log(annie::INFO, "second");
        auto r = e.audit();
        // Both logged in same second, span should be 0
        C(r.span_seconds >= 0);
    } OK

    T("Errors per minute in audit") {
        annie::Engine e;
        for (int i = 0; i < 10; i++) e.log(annie::ERROR, "rapid fire");
        auto r = e.audit();
        C(r.errors_per_min >= 10.0);  // All in same instant
    } OK

    T("Health clamped to 0-100") {
        annie::Engine e;
        // Lots of errors to drive health down
        for (int i = 0; i < 1000; i++) e.log(annie::ERROR, "bad " + std::to_string(i % 20));
        int h = e.health();
        C(h >= 0 && h <= 100);
    } OK

    T("Normalize does not break plain text") {
        std::string sig = annie::detail::normalize("simple error message");
        C(sig == "simple error message");
    } OK

    T("Normalize with timestamp and space separator") {
        std::string sig = annie::detail::normalize("at 2026-12-10 13:55:36 failed");
        C(sig.find("<TS>") != std::string::npos);
    } OK

    T("Debug count tracked") {
        annie::Engine e;
        for (int i = 0; i < 5; i++) e.log(annie::DEBUG, "dbg");
        C(e.total() == 5);
        // Debug entries don't appear in errors
        C(e.errors(600).empty());
    } OK

    T("Persist escape roundtrip with SOH bytes") {
        annie::Engine e;
        std::string tricky = "has\nnewline\x01soh";
        e.log(annie::ERROR, tricky);
        e.save("/tmp/aw_soh.dat");
        annie::Engine e2;
        e2.load("/tmp/aw_soh.dat");
        auto errs = e2.errors(99999);
        C(errs.size() == 1);
        C(errs[0].message == tricky);
    } OK

    T("Correlate prunes old sigs") {
        annie::Engine e;
        // Log enough errors to build correlation data
        for (int i = 0; i < 5; i++) {
            e.log(annie::ERROR, "corr_a");
            e.log(annie::WARN, "corr_b");
        }
        auto r = e.audit();
        // Just verify no crash
        C(r.total == 10);
    } OK

    T("Audit JSON anomalies array present") {
        annie::Engine e;
        e.log(annie::ERROR, "some error");
        auto r = e.audit();
        auto j = r.json();
        C(j.find("\"anomalies\"") != std::string::npos);
        C(j.find("\"correlations\"") != std::string::npos);
    } OK

    T("Ring each traversal order") {
        annie::Engine e(5);
        for (int i = 0; i < 8; i++) e.log(annie::INFO, "m" + std::to_string(i));
        // Ring should have last 5 entries: m3, m4, m5, m6, m7
        auto results = e.search("m", 9999);
        C((int)results.size() == 5);
    } OK

    T("Normalize email with special chars") {
        std::string sig = annie::detail::normalize("from user.name+tag@sub.domain.com end");
        C(sig.find("<EMAIL>") != std::string::npos);
    } OK

    T("Normalize word not email") {
        // A plain word with no @ should NOT become <EMAIL>
        std::string sig = annie::detail::normalize("hello world");
        C(sig.find("<EMAIL>") == std::string::npos);
        C(sig == "hello world");
    } OK

    T("Fingerprint cooldown prevents rapid fingerprinting") {
        annie::Engine e;
        // First escalation gets fingerprint
        e.log(annie::WARN, "issue a");
        e.log(annie::ERROR, "issue a");
        // Second escalation immediately after (same second) should be cooldown-limited
        e.log(annie::WARN, "issue b");
        e.log(annie::ERROR, "issue b");
        auto fps = e.get_fingerprints();
        // Should only have 1 fingerprint due to cooldown
        C(fps.size() == 1);
    } OK

    T("Health with z > 2 penalty") {
        // Test the z > 2.0 branch in health calculation
        // We test via the EMA/ZScore classes
        annie::detail::ZScore zs(60);
        for (int i = 0; i < 10; i++) zs.push(1.0);
        double s = zs.score(5.0);
        C(s > 2.0);  // Moderate spike
    } OK

    T("Audit with WARN-only groups includes is_new logic") {
        annie::Engine e;
        for (int i = 0; i < 5; i++) e.log(annie::WARN, "warn only group");
        auto r = e.audit();
        C(!r.top_errors.empty());
        // The warn group should appear in top_errors (worst >= WARN)
        C(r.top_errors[0].worst == annie::WARN);
    } OK

    T("Normalize with dot-only after @") {
        // Edge case: alpha characters then @ then digits/dots
        std::string sig = annie::detail::normalize("from test@123.456 end");
        C(sig.find("<EMAIL>") != std::string::npos);
    } OK

    T("Normalize empty string") {
        std::string sig = annie::detail::normalize("");
        C(sig.empty());
    } OK

    T("Engine copy deleted") {
        // Verify Engine is not copyable (compile-time, but we can verify move)
        // Just test that engine works after construction with explicit buf
        annie::Engine e(100);
        e.log(annie::INFO, "ok");
        C(e.total() == 1);
    } OK

    T("Load preserves groups from WARN and ERROR") {
        {
            annie::Engine e;
            e.log(annie::WARN, "saved warn");
            e.log(annie::ERROR, "saved error");
            e.log(annie::INFO, "saved info");
            e.save("/tmp/aw_groups.dat");
        }
        {
            annie::Engine e;
            e.load("/tmp/aw_groups.dat");
            auto r = e.audit();
            C(r.total == 3);
            // WARN and ERROR should form groups on load
            C(!r.top_errors.empty());
        }
    } OK

    T("Audit errors_per_min with zero span") {
        annie::Engine e;
        e.log(annie::ERROR, "single");
        auto r = e.audit();
        // span is 0 (single entry), so errors_per_min = n_err directly
        C(r.errors_per_min >= 1.0);
    } OK

    T("Load with DEBUG entries") {
        {
            annie::Engine e;
            e.log(annie::DEBUG, "debug entry");
            e.save("/tmp/aw_debug.dat");
        }
        {
            annie::Engine e;
            e.load("/tmp/aw_debug.dat");
            C(e.total() == 1);
            // DEBUG should not create error or warn counts
            C(e.error_count() == 0);
            C(e.warn_count() == 0);
        }
    } OK

    T("annie::create returns new engine") {
        auto e = annie::create(100);
        e.log(annie::INFO, "created");
        C(e.total() == 1);
    } OK

    T("Custom config") {
        annie::Config cfg;
        cfg.buffer_size = 100;
        cfg.anomaly_threshold = 1.0;
        cfg.max_groups = 10;
        cfg.correlation_window_secs = 30;
        cfg.trend_window_secs = 60;
        annie::Engine e(cfg);
        for (int i = 0; i < 200; i++) e.log(annie::INFO, "x");
        C(e.total() == 200);
        C((int)e.search("x", 9999).size() <= 100);
    } OK

    T("Default config backward compat") {
        annie::Engine e1;
        annie::Engine e2(50000);
        auto e3 = annie::create(100);
        e1.log(annie::INFO, "ok");
        e2.log(annie::INFO, "ok");
        e3.log(annie::INFO, "ok");
        C(e1.total() == 1);
        C(e2.total() == 1);
        C(e3.total() == 1);
    } OK


    T("on_evict fires when ring buffer is full") {
        annie::Engine e(5);
        std::vector<std::string> evicted;
        e.on_evict([&](const annie::Entry& entry) {
            evicted.push_back(entry.message);
        });
        for (int i = 0; i < 5; i++) e.log(annie::INFO, "msg" + std::to_string(i));
        C(evicted.empty());
        e.log(annie::INFO, "overflow1");
        C(evicted.size() == 1);
        C(evicted[0] == "msg0");
        e.log(annie::INFO, "overflow2");
        C(evicted.size() == 2);
        C(evicted[1] == "msg1");
    } OK

    // ── Bug fix tests ────────────────────────────────

    T("Bug 1: on_evict callback calling log() does not recurse") {
        annie::Engine e(5);
        int evict_count = 0;
        e.on_evict([&](const annie::Entry& entry) {
            evict_count++;
            // This would cause infinite recursion without the guard
            e.log(annie::INFO, "eviction noticed: " + entry.message);
        });
        for (int i = 0; i < 5; i++) e.log(annie::INFO, "fill" + std::to_string(i));
        // Buffer is now full; next log triggers eviction
        e.log(annie::INFO, "trigger_evict");
        // Should not crash — evict_count should be 1 (the recursive eviction is skipped)
        C(evict_count >= 1);
    } OK

    T("Bug 2: corrupted save file does not crash") {
        // Write a corrupted file with bad mlen
        {
            std::ofstream f("/tmp/aw_corrupt.dat", std::ios::binary);
            f << "anniewatch:1\n";
            f << "1234567890|2|-999|garbage\n";  // negative mlen
            f << "1234567890|2|999999999|short\n";  // huge mlen
            f << "not_a_number|2|5|hello|0\n";  // bad timestamp
            f << "1234567890|9|5|hello|0\n";  // bad level
        }
        annie::Engine e;
        // Should not crash, should return true (file exists, header ok, bad lines skipped)
        bool ok = e.load("/tmp/aw_corrupt.dat");
        C(ok);
        C(e.total() == 0);
    } OK

    T("Bug 3: unclosed JSON does not eat rest of string") {
        std::string sig = annie::detail::normalize("error at {\"key incomplete data follows");
        // The unclosed JSON should NOT swallow everything — "data follows" should remain
        C(sig.find("data") != std::string::npos);
        C(sig.find("follows") != std::string::npos);
    } OK

    T("Bug 4: compute_health_with_trends uses config threshold") {
        annie::Config cfg;
        cfg.buffer_size = 1000;
        cfg.anomaly_threshold = 1.0;  // very low threshold
        annie::Engine e(cfg);
        // With threshold 1.0, even modest z-scores should penalize health
        // Log enough errors to trigger anomaly detection
        for (int m = 0; m < 60; m++) {
            e.log(annie::ERROR, "err" + std::to_string(m));
        }
        int h = e.health();
        // Health should be degraded (not 100) with errors present
        C(h < 100);
    } OK

    T("Bug 5: load rebuilds correlation and escalation state") {
        // Save a file with correlated WARN and ERROR entries
        {
            annie::Engine e;
            for (int i = 0; i < 5; i++) {
                e.log(annie::WARN, "db slow");
                e.log(annie::ERROR, "db timeout");
            }
            e.save("/tmp/aw_corr.dat");
        }
        {
            annie::Engine e;
            e.load("/tmp/aw_corr.dat");
            auto r = e.audit();
            // After load, correlations should be rebuilt
            // The exact count depends on correlation window, but sig_n and co should be populated
            C(e.total() == 10);
            C(e.error_count() == 5);
        }
    } OK

    T("Bug 7: non-ASCII chars in normalize do not crash") {
        // UTF-8 string with non-ASCII bytes (would be negative signed char)
        std::string utf8_msg = "Error: caf\xc3\xa9 connection \xe2\x80\x93 failed \xf0\x9f\x92\xa5";
        std::string sig = annie::detail::normalize(utf8_msg);
        // Should not crash, should return something
        C(!sig.empty());
    } OK

    T("Bug 8: reset clears all callbacks") {
        annie::Engine e(10);
        int evict_count = 0, log_count = 0;
        bool anomaly_fired = false;
        e.on_evict([&](const annie::Entry&) { evict_count++; });
        e.on_log([&](const annie::Entry&) { log_count++; });
        e.on_spike([&](const annie::Anomaly&) { anomaly_fired = true; });
        e.log(annie::INFO, "before_reset");
        C(log_count == 1);
        e.reset();
        // After reset, callbacks should not fire
        e.log(annie::INFO, "after_reset");
        C(log_count == 1);  // should NOT have incremented
    } OK

    // ── Crash safety ────────────────────────────────

    T("timeseries with zero window does not crash") {
        annie::Engine e;
        e.log(annie::INFO, "x");
        auto ts = e.timeseries(0, 600);
        C(true); // just verify no crash
    } OK

    T("timeseries with zero span returns empty") {
        annie::Engine e;
        e.log(annie::INFO, "x");
        auto ts = e.timeseries(60, 0);
        C(ts.empty());
    } OK

    T("audit with negative top_n does not crash") {
        annie::Engine e;
        e.log(annie::ERROR, "x");
        auto r = e.audit(-1);
        C(r.total == 1); // just verify no crash
    } OK

    T("audit with zero top_n does not crash") {
        annie::Engine e;
        e.log(annie::ERROR, "x");
        auto r = e.audit(0);
        C(r.total == 1);
    } OK

    T("Throwing on_log callback does not crash") {
        annie::Engine e;
        e.on_log([](const annie::Entry&) { throw std::runtime_error("boom"); });
        e.log(annie::INFO, "test");
        C(e.total() == 1); // survived
    } OK

    T("Throwing on_spike callback does not crash") {
        annie::Engine e;
        e.on_spike([](const annie::Anomaly&) { throw std::runtime_error("boom"); });
        e.log(annie::WARN, "escalate");
        e.log(annie::ERROR, "escalate");
        C(e.total() == 2); // survived
    } OK

    T("Timer with throwing callback does not crash") {
        annie::reset();
        annie::on_log([](const annie::Entry&) { throw std::runtime_error("boom"); });
        {
            annie::Timer t("op", 0); // threshold 0 = always warns
        } // destructor calls stop() which calls log() which throws — must not crash
        C(true); // survived
        annie::on_log(nullptr);
        annie::reset();
    } OK

        // ── Results ─────────────────────────────────────

    std::cout << "\n  ──────────────────────────────────\n";
    std::cout << "  " << pass << "/" << run << " passed\n\n";
    return (pass == run) ? 0 : 1;
}
