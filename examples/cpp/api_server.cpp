/*
 * Example: API server with DDoS detection
 * Build: g++ -std=c++17 -O2 -pthread -o api_server api_server.cpp
 */
#include "../../include/anniewatch.h"
#include <iostream>
#include <thread>
#include <chrono>
#include <cstdlib>

int main() {
    srand(42);
    std::cout << "\n  anniewatch — DDoS detection example\n";
    std::cout << "  ────────────────────────────────────\n\n";

    // Alert on spikes
    annie::on_spike([](const annie::Anomaly& a) {
        std::cout << "  ** ALERT: " << a.description << "\n";
    });

    // Normal traffic
    std::cout << "  Phase 1: Normal traffic (100 requests)...\n";
    for (int i = 0; i < 100; i++) {
        annie::log(annie::INFO, "GET /api/data 200");
        if (rand() % 20 == 0)
            annie::log(annie::ERROR, "GET /api/data 500 — db timeout");
    }

    std::cout << "  Health: " << annie::health() << "/100\n\n";

    // DDoS attack — flood of auth failures
    std::cout << "  Phase 2: DDoS attack (500 auth failures)...\n";
    for (int i = 0; i < 500; i++) {
        annie::log(annie::ERROR, "POST /login 401 — invalid credentials from 10.0.0." + std::to_string(rand() % 255));
    }

    auto r = annie::audit();
    std::cout << "\n  Health: " << r.health << "/100\n";
    std::cout << "  Anomaly detected: " << (r.anomaly ? "YES" : "no") << "\n";
    std::cout << "  Error rate: " << (int)(r.error_rate * 100) << "%\n";
    std::cout << "  Top errors:\n";
    for (auto& g : r.top_errors)
        std::cout << "    " << g.count << "x  " << g.sample.substr(0, 60) << "\n";

    if (!r.fingerprints.empty()) {
        std::cout << "\n  Fingerprints captured: " << r.fingerprints.size() << "\n";
        std::cout << "    Trigger: " << r.fingerprints.back().trigger << "\n";
    }

    std::cout << "\n  ────────────────────────────────────\n\n";
}
