// blipwatch v1.0 tests
#include "../include/blipwatch.h"
#include <iostream>
#include <cassert>

int run = 0, pass = 0;
#define T(name) std::cout << "  " << (++run) << ". " << name << "... "; try {
#define OK pass++; std::cout << "OK\n"; } catch (const std::exception& e) { std::cout << "FAIL: " << e.what() << "\n"; }
#define C(x) if (!(x)) throw std::runtime_error(#x)

int main() {
    std::cout << "\n  blipwatch v1.0\n  ──────────────────────────────────\n\n";

    T("Counts") {
        blip::Engine e;
        e.log(blip::INFO, "ok"); e.log(blip::ERROR, "bad"); e.log(blip::WARN, "meh");
        C(e.total() == 3); C(e.error_count() == 1); C(e.warn_count() == 1);
    } OK

    T("Errors query") {
        blip::Engine e;
        e.log(blip::INFO, "ok"); e.log(blip::ERROR, "bad"); e.log(blip::FATAL, "dead");
        C(e.errors(600).size() == 2);
    } OK

    T("Port normalization") {
        blip::Engine e;
        e.log(blip::ERROR, "refused db:5432"); e.log(blip::ERROR, "refused db:5433");
        C(e.audit().top_errors.size() == 1); C(e.audit().top_errors[0].count == 2);
    } OK

    T("IP normalization") {
        blip::Engine e;
        e.log(blip::ERROR, "blocked 10.0.2.15"); e.log(blip::ERROR, "blocked 192.168.1.1");
        C(e.audit().top_errors.size() == 1);
    } OK

    T("URL normalization") {
        blip::Engine e;
        e.log(blip::ERROR, "fetch https://api.com/v1"); e.log(blip::ERROR, "fetch https://api.com/v2");
        C(e.audit().top_errors.size() == 1);
    } OK

    T("Path normalization") {
        blip::Engine e;
        e.log(blip::ERROR, "missing /var/log/app/a.tmp"); e.log(blip::ERROR, "missing /var/log/app/b.tmp");
        C(e.audit().top_errors.size() == 1);
    } OK

    T("Different errors stay separate") {
        blip::Engine e;
        e.log(blip::ERROR, "timeout"); e.log(blip::ERROR, "out of memory");
        C(e.audit().top_errors.size() == 2);
    } OK

    T("Context search") {
        blip::Engine e;
        e.log(blip::ERROR, "fail", {{"user", "u1"}}); e.log(blip::ERROR, "fail", {{"user", "u2"}});
        C(e.search("user", "u1", 600).size() == 1);
    } OK

    T("Text search") {
        blip::Engine e;
        e.log(blip::ERROR, "database timeout"); e.log(blip::INFO, "cache hit");
        C(e.search("database", 600).size() == 1);
    } OK

    T("Audit report") {
        blip::Engine e;
        for (int i = 0; i < 10; i++) e.log(blip::INFO, "ok");
        for (int i = 0; i < 3; i++) e.log(blip::ERROR, "fail");
        auto r = e.audit();
        C(r.total == 13); C(r.errors == 3); C(r.infos == 10);
        C(r.error_rate > 0.22 && r.error_rate < 0.24);
    } OK

    T("Health score") {
        blip::Engine e;
        for (int i = 0; i < 100; i++) e.log(blip::INFO, "ok");
        int h1 = e.health();
        for (int i = 0; i < 50; i++) e.log(blip::ERROR, "bad");
        int h2 = e.health();
        C(h2 < h1);
    } OK

    T("JSON export") {
        blip::Engine e;
        e.log(blip::ERROR, "test \"quotes\"");
        auto j = e.audit().json();
        C(j.find("\"health\"") != std::string::npos);
        C(j.find("\\\"quotes\\\"") != std::string::npos);
    } OK

    T("Persistence") {
        { blip::Engine e; e.log(blip::ERROR, "saved", {{"k","v"}}); e.save("/tmp/bw_test.dat"); }
        { blip::Engine e; e.load("/tmp/bw_test.dat"); C(e.total() == 1); C(e.error_count() == 1); }
    } OK

    T("Time series") {
        blip::Engine e;
        e.log(blip::ERROR, "fail"); e.log(blip::INFO, "ok"); e.log(blip::INFO, "ok");
        auto ts = e.timeseries(60, 600);
        C(!ts.empty()); C(ts[0].errors == 1); C(ts[0].total == 3);
    } OK

    T("Ring buffer bounds") {
        blip::Engine e(100);
        for (int i = 0; i < 500; i++) e.log(blip::INFO, "x");
        C(e.total() == 500);
        C((int)e.search("x", 9999).size() <= 100);
    } OK

    T("Reset") {
        blip::Engine e;
        e.log(blip::ERROR, "x"); e.reset();
        C(e.total() == 0); C(e.errors(600).empty());
    } OK

    T("Callback") {
        blip::Engine e; int n = 0;
        e.on_log([&](const blip::Entry&) { n++; });
        e.log(blip::INFO, "a"); e.log(blip::ERROR, "b");
        C(n == 2);
    } OK

    T("Exception capture") {
        blip::Engine e;
        try { throw std::runtime_error("boom"); }
        catch (const std::exception& ex) { e.capture(ex); }
        C(e.error_count() == 1);
        auto r = e.audit();
        C(!r.top_errors.empty());
    } OK

    T("Escalation") {
        blip::Engine e; bool fired = false;
        e.on_spike([&](const blip::Anomaly& a) { if (a.type == "escalation") fired = true; });
        e.log(blip::WARN, "disk full"); e.log(blip::ERROR, "disk full");
        C(fired);
    } OK

    T("Global API") {
        blip::reset();
        blip::log(blip::ERROR, "global err"); blip::log(blip::INFO, "global info");
        C(blip::audit().total == 2); C(blip::audit().errors == 1);
        C(!blip::audit().json().empty());
        blip::reset();
    } OK

    T("Macros with source location") {
        blip::reset();
        BLIP(blip::ERROR, "macro error");
        auto errs = blip::errors(600);
        C(errs.size() == 1);
        C(!errs[0].file.empty()); // should have file info
        blip::reset();
    } OK

    std::cout << "\n  ──────────────────────────────────\n";
    std::cout << "  " << pass << "/" << run << " passed\n\n";
    return (pass == run) ? 0 : 1;
}
