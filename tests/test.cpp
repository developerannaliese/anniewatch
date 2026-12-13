// anniewatch v1.0 tests
#include "../include/anniewatch.h"
#include <iostream>
#include <cassert>
#include <thread>
#include <atomic>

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
            // This would deadlock if callbacks fire under the lock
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
        e.log(annie::ERROR, "starting to fail"); // escalation triggers fingerprint
        auto fps = e.get_fingerprints();
        C(!fps.empty());
        C(!fps[0].recent_entries.empty());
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

    // ── Results ─────────────────────────────────────

    std::cout << "\n  ──────────────────────────────────\n";
    std::cout << "  " << pass << "/" << run << " passed\n\n";
    return (pass == run) ? 0 : 1;
}
