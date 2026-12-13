/*
 * anniewatch example — simulated API server
 *
 * Build:  g++ -std=c++17 -O2 -o example example.cpp
 * Run:    ./example
 */

#include "../include/anniewatch.h"
#include <iostream>
#include <iomanip>
#include <string>
#include <vector>
#include <thread>
#include <chrono>
#include <cstdlib>
#include <stdexcept>
#include <fstream>

class DbError : public std::runtime_error { public: using std::runtime_error::runtime_error; };
class AuthError : public std::runtime_error { public: using std::runtime_error::runtime_error; };
class PaymentError : public std::runtime_error { public: using std::runtime_error::runtime_error; };

std::string db_query(const std::string& sql) {
    annie::Timer t("db.query", 50);
    std::this_thread::sleep_for(std::chrono::milliseconds(rand() % 80));
    if (rand() % 15 == 0)
        throw DbError("Connection timeout to db-primary:5432");
    return "ok";
}

void auth_check(const std::string& token) {
    if (token == "expired") throw AuthError("Token expired");
    if (token == "invalid") throw AuthError("Invalid JWT signature");
}

void charge(const std::string& user, double amount) {
    annie::Timer t("payment", 100);
    std::this_thread::sleep_for(std::chrono::milliseconds(rand() % 120));
    if (rand() % 10 == 0) throw PaymentError("Declined: insufficient funds");
    if (rand() % 20 == 0) throw PaymentError("Gateway timeout");
}

void handle(int id, const std::string& path, const std::string& user, const std::string& token) {
    annie::Context ctx = {{"req", std::to_string(id)}, {"path", path}, {"user", user}};
    try {
        auth_check(token);
        if (path == "/users")       db_query("SELECT * FROM users WHERE id=" + user);
        else if (path == "/orders") db_query("SELECT * FROM orders WHERE uid=" + user);
        else if (path == "/pay")    charge(user, 49.99);
        else if (path == "/search") { db_query("SELECT * FROM products"); db_query("SELECT * FROM inventory"); }
    } catch (const std::exception& ex) {
        ANNIE_CATCH_CTX(ex, ctx);
    }
}

int main() {
    srand(42);

    std::cout << "\n  anniewatch example\n";
    std::cout << "  ──────────────────────────────────\n\n";

    annie::sink("/tmp/anniewatch_example.log", annie::WARN);
    annie::on_spike([](const annie::Anomaly& a) {
        std::cout << "  ** ALERT: " << a.description << "\n";
    });

    std::vector<std::string> paths = {"/users", "/orders", "/pay", "/search"};
    std::vector<std::string> tokens = {"valid", "valid", "expired", "valid", "invalid"};
    std::vector<std::string> users = {"u-1001", "u-1002", "u-1003", "u-1004", "u-1005"};

    std::cout << "  Processing 200 requests...\n\n";
    for (int i = 0; i < 200; i++) {
        handle(1000 + i, paths[rand() % paths.size()], users[rand() % users.size()], tokens[rand() % tokens.size()]);
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    auto r = annie::audit();

    std::string bar;
    for (int i = 0; i < 20; i++) bar += (i < r.health / 5) ? "\xe2\x96\x88" : "\xe2\x96\x91";
    std::cout << "  Health: [" << bar << "] " << r.health << "/100\n\n";

    std::cout << "  Total: " << r.total << "  Errors: " << r.errors
              << "  Rate: " << std::fixed << std::setprecision(1) << (r.error_rate * 100) << "%\n\n";

    std::cout << "  Top errors:\n";
    for (int i = 0; i < (int)r.top_errors.size() && i < 5; i++) {
        auto& g = r.top_errors[i];
        std::cout << "    " << std::setw(4) << g.count << "x  " << g.sample.substr(0, 55)
                  << (g.trending ? " ^" : "") << "\n";
    }

    if (!r.anomalies.empty()) {
        std::cout << "\n  Anomalies:\n";
        for (auto& a : r.anomalies)
            std::cout << "    [" << a.type << "] " << a.description << "\n";
    }

    if (!r.correlations.empty()) {
        std::cout << "\n  Correlations:\n";
        for (int i = 0; i < std::min(3, (int)r.correlations.size()); i++)
            std::cout << "    \"" << r.correlations[i].error_a.substr(0, 35) << "\" -> \""
                      << r.correlations[i].error_b.substr(0, 35) << "\"\n";
    }

    if (!r.fingerprints.empty()) {
        std::cout << "\n  Fingerprints: " << r.fingerprints.size() << " captured\n";
        auto& fp = r.fingerprints.back();
        std::cout << "    Latest: " << fp.trigger << "\n";
        std::cout << "    Health: " << fp.health << "  Errors/min: " << fp.errors_per_min << "\n";
    }

    std::ofstream("/tmp/anniewatch_report.json") << r.json();
    annie::stop_sink();
    std::cout << "\n  JSON -> /tmp/anniewatch_report.json\n";
    std::cout << "  Logs -> /tmp/anniewatch_example.log\n";
    std::cout << "\n  ──────────────────────────────────\n\n";
}
