/*
 * anniewatch.h — Embeddable log intelligence for C++
 * Version 1.1.3
 *
 * One header. Zero dependencies. Drop in and go.
 *
 * LOG:
 *   annie::log(annie::ERROR, "db timeout");
 *   annie::log(annie::ERROR, "db timeout", {{"host","db-01"}});
 *   annie::capture(ex);
 *
 * ASK:
 *   annie::audit()        → full report
 *   annie::health()       → 0-100 score
 *   annie::is_anomaly()   → bool
 *   annie::errors(600)    → errors in last 10min
 *   annie::search("db")   → find matching entries
 *
 * CONFIGURE:
 *   annie::sink("app.log")       → auto-write to file
 *   annie::on_spike(callback)    → alert on anomalies
 *   annie::save("state.dat")     → persist / restore
 *
 * MIT License — github.com/developerannaliese/anniewatch
 */

#ifndef ANNIEWATCH_H
#define ANNIEWATCH_H

#include <string>
#include <vector>
#include <deque>
#include <map>
#include <unordered_map>
#include <mutex>
#include <shared_mutex>
#include <ctime>
#include <cmath>
#include <algorithm>
#include <sstream>
#include <iomanip>
#include <functional>
#include <chrono>
#include <fstream>
#include <cstring>
#include <stdexcept>
#include <typeinfo>

#if defined(__GNUC__) || defined(__clang__)
#include <cxxabi.h>
#endif

namespace annie {

// =====================================================================
//  PUBLIC TYPES
// =====================================================================

enum Level { DEBUG = 0, INFO = 1, WARN = 2, ERROR = 3, FATAL = 4 };

using Context = std::vector<std::pair<std::string, std::string>>;

inline const char* level_str(Level l) {
    switch (l) {
        case DEBUG: return "DEBUG";
        case INFO:  return "INFO";
        case WARN:  return "WARN";
        case ERROR: return "ERROR";
        case FATAL: return "FATAL";
    }
    return "?";
}

struct Config {
    int buffer_size = 50000;
    double anomaly_threshold = 3.0;
    int correlation_window_secs = 60;
    int fingerprint_cooldown_secs = 60;
    int max_fingerprints = 50;
    int max_groups = 2000;
    int trend_window_secs = 300;
};

struct Entry {
    Level level;
    std::string message;
    std::string signature;
    std::string error_type;
    Context ctx;
    std::string file;
    int line = 0;
    time_t timestamp;
};

struct ErrorGroup {
    std::string signature;
    std::string sample;
    int count = 0;
    int recent = 0;         // count in last 5 min
    int previous = 0;       // count in prior 5 min
    time_t first_seen = 0;
    time_t last_seen = 0;
    double rate = 0;        // per minute (EMA smoothed)
    bool trending = false;
    bool is_new = false;
    Level worst = ERROR;
};

struct Anomaly {
    std::string type;       // spike, trending, new_error, escalation
    std::string description;
    double score;           // 0-1
    time_t at;
};

struct Correlation {
    std::string error_a;
    std::string error_b;
    double confidence;
    int times;
};

struct TimePoint {
    time_t t;
    int errors = 0;
    int warns = 0;
    int total = 0;
};

struct Fingerprint {
    time_t at;                              // when it was captured
    std::string trigger;                    // what caused it
    double z_score;                         // how abnormal
    int health;                             // health at time of capture
    int errors_per_min;                     // current error rate
    std::vector<Entry> recent_entries;      // last N entries before the anomaly
    std::vector<ErrorGroup> active_errors;  // error groups at that moment
};

struct Report {
    int total, errors, warns, infos;
    double error_rate;
    double errors_per_min;
    int span_seconds;
    int health;             // 0-100
    bool anomaly;
    std::vector<ErrorGroup> top_errors;
    std::vector<Anomaly> anomalies;
    std::vector<Correlation> correlations;
    std::vector<Fingerprint> fingerprints;

    std::string json() const;
};

// =====================================================================
//  INTERNALS
// =====================================================================

namespace detail {

// --- Demangle ----------------------------------------------------------

inline std::string demangle(const char* name) {
#if defined(__GNUC__) || defined(__clang__)
    int s = 0;
    char* d = abi::__cxa_demangle(name, nullptr, nullptr, &s);
    std::string r = (s == 0 && d) ? d : name;
    free(d);
    return r;
#else
    return name;
#endif
}

// --- Safe ctype wrappers (avoid UB with negative char values) ----------

inline bool is_alpha(char c) { return std::isalpha(static_cast<unsigned char>(c)); }
inline bool is_digit(char c) { return std::isdigit(static_cast<unsigned char>(c)); }
inline bool is_alnum(char c) { return std::isalnum(static_cast<unsigned char>(c)); }
// --- Normalize: collapse variable parts so similar errors group --------

inline bool hex(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

inline std::string normalize(const std::string& m) {
    std::string o;
    o.reserve(m.size());
    int i = 0, n = (int)m.size();

    while (i < n) {
        // JSON blobs
        if (m[i] == '{' && i + 1 < n && m[i + 1] == '"') {
            int start = i;
            int d = 0;
            int j = i;
            bool matched = false;
            while (j < n) {
                if (m[j] == '{') d++;
                else if (m[j] == '}') { d--; if (!d) { j++; matched = true; break; } }
                j++;
            }
            if (matched) { o += "<JSON>"; i = j; continue; }
            // Not matched — just output the '{' and continue
            o += m[i++]; continue;
        }
        // URLs
        if (i + 8 < n && (m.compare(i, 7, "http://") == 0 || m.compare(i, 8, "https://") == 0)) {
            o += "<URL>";
            while (i < n && m[i] != ' ' && m[i] != '"' && m[i] != '\'') i++;
            continue;
        }
        // File paths
        if ((m[i] == '/' && i + 1 < n && is_alpha(m[i + 1])) ||
            (i + 2 < n && is_alpha(m[i]) && m[i + 1] == ':' && m[i + 2] == '\\')) {
            int s = i;
            while (i < n && m[i] != ' ' && m[i] != '"' && m[i] != '\'' && m[i] != ')') i++;
            int seps = 0;
            for (int j = s; j < i; j++) if (m[j] == '/' || m[j] == '\\') seps++;
            o += (seps >= 2) ? "<PATH>" : m.substr(s, i - s);
            continue;
        }
        // Digits: UUIDs, timestamps, IPs, numbers
        if (is_digit(m[i])) {
            // UUID
            if (i + 35 < n) {
                bool ok = true; int c = i;
                for (int seg : {8,4,4,4,12}) {
                    for (int j = 0; j < seg && c < n; j++, c++) if (!hex(m[c])) { ok = false; break; }
                    if (!ok) break;
                    if (seg != 12 && c < n) { if (m[c] != '-') { ok = false; break; } c++; }
                }
                if (ok && c - i >= 36) { o += "<UUID>"; i = c; continue; }
            }
            // Timestamp
            if (i + 18 < n && m[i+4] == '-' && m[i+7] == '-') {
                o += "<TS>"; i += 10;
                if (i < n && (m[i] == 'T' || m[i] == ' ')) { i++; while (i < n && (is_digit(m[i]) || m[i] == ':' || m[i] == '.')) i++; }
                continue;
            }
            // IP
            { int si = i, dots = 0, segs = 0; bool ok = true;
              for (int s = 0; s < 4 && si < n; s++) {
                  int ns = si; while (si < n && is_digit(m[si])) si++;
                  if (si - ns == 0 || si - ns > 3) { ok = false; break; }
                  int octet = 0;
                  for (int j = ns; j < si; j++) octet = octet * 10 + (m[j] - '0');
                  if (octet > 255) { ok = false; break; }
                  segs++;
                  if (s < 3) { if (si < n && m[si] == '.') { dots++; si++; } else { ok = false; break; } }
              }
              if (ok && dots == 3 && segs == 4) { o += "<IP>"; i = si; continue; }
            }
            // Number
            { int s = i; while (i < n && is_digit(m[i])) i++;
              o += (i - s >= 4) ? "<N>" : m.substr(s, i - s); continue; }
        }
        // Hex strings
        if (hex(m[i]) && !is_digit(m[i]) && i + 15 < n) {
            int s = i; while (i < n && hex(m[i])) i++;
            o += (i - s >= 16) ? "<HEX>" : m.substr(s, i - s); continue;
        }
        // Email
        if (is_alpha(m[i])) {
            int s = i;
            while (i < n && (is_alnum(m[i]) || m[i] == '.' || m[i] == '_' || m[i] == '-' || m[i] == '+')) i++;
            if (i < n && m[i] == '@') { i++; while (i < n && (is_alnum(m[i]) || m[i] == '.' || m[i] == '-')) i++; o += "<EMAIL>"; continue; }
            o += m.substr(s, i - s); continue;
        }
        o += m[i++];
    }
    return o;
}

// --- Ring buffer -------------------------------------------------------

template <typename T>
class Ring {
    std::vector<T> b;
    int h = 0, c = 0, cap;
public:
    Ring(int n = 50000) : cap(std::max(n, 1)) { b.resize(cap); }
    void push(const T& v) { b[h] = v; h = (h + 1) % cap; if (c < cap) c++; }
    const T* next_evict() const { return (c == cap) ? &b[h] : nullptr; }
    int count() const { return c; }
    int capacity() const { return cap; }

    template <typename F> void each(F f) const {
        int s = (c < cap) ? 0 : h;
        for (int i = 0; i < c; i++) f(b[(s + i) % cap]);
    }
    template <typename F> void since(time_t t, F f) const {
        if (c == 0) return;
        int s = (c < cap) ? 0 : h;
        // Binary search for first entry with timestamp >= t
        // Assumes entries are in chronological order (non-decreasing timestamps)
        int lo = 0, hi = c;
        while (lo < hi) {
            int mid = lo + (hi - lo) / 2;
            if (b[(s + mid) % cap].timestamp < t) lo = mid + 1;
            else hi = mid;
        }
        for (int i = lo; i < c; i++) f(b[(s + i) % cap]);
    }
};

// --- EMA ---------------------------------------------------------------

struct EMA {
    double val = 0, alpha;
    bool ready = false;
    EMA(double a = 0.3) : alpha(a) {}
    void push(double v) { val = ready ? alpha * v + (1 - alpha) * val : v; ready = true; }
};

// --- Z-Score -----------------------------------------------------------

struct ZScore {
    std::deque<double> w;
    int cap;
    ZScore(int n = 60) : cap(n) {}
    void push(double v) { w.push_back(v); if ((int)w.size() > cap) w.pop_front(); }
    double score(double v) const {
        if ((int)w.size() < 5) return 0;
        double sum = 0; for (double x : w) sum += x;
        double mean = sum / w.size(), var = 0;
        for (double x : w) var += (x - mean) * (x - mean);
        double sd = std::sqrt(var / w.size());
        return (sd < 0.001) ? ((v > mean) ? 10.0 : 0) : (v - mean) / sd;
    }
    int samples() const { return (int)w.size(); }
};

inline std::string json_escape(const std::string& s) {
    std::string o; o.reserve(s.size());
    for (char c : s) {
        switch (c) {
            case '"': o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n"; break;
            case '\r': o += "\\r"; break;
            case '\t': o += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8]; snprintf(buf, sizeof(buf), "\\u%04x", (unsigned char)c);
                    o += buf;
                } else { o += c; }
        }
    }
    return o;
}

} // namespace detail

// =====================================================================
//  ENGINE
// =====================================================================

class Engine {
    Config cfg_;
    mutable std::shared_mutex mx;
    detail::Ring<Entry> ring;

    // Minute buckets
    std::map<time_t, int> err_min;

    // Groups
    std::unordered_map<std::string, ErrorGroup> groups;

    // Counts
    int n_total = 0, n_err = 0, n_warn = 0, n_info = 0, n_debug = 0;
    time_t t_first = 0, t_last = 0;

    // Anomaly
    detail::EMA ema{0.3};
    detail::ZScore zscore{60};
    double last_z = 0;

    // Correlation
    std::unordered_map<std::string, std::unordered_map<std::string, int>> co;
    std::unordered_map<std::string, int> sig_n;
    std::deque<std::pair<time_t, std::string>> recent_sigs;

    // Escalation
    std::unordered_map<std::string, Level> sig_worst;

    // Fingerprints
    std::vector<Fingerprint> fingerprints;
    time_t last_fingerprint = 0;

    // Callbacks
    std::function<void(const Entry&)> cb_entry;
    std::function<void(const Anomaly&)> cb_anomaly;
    std::function<void(const Entry&)> cb_evict;

    // Sink
    std::ofstream sink_f;
    Level sink_lvl = DEBUG;

    time_t to_min(time_t t) const { return t - (t % 60); }

    int compute_health() const {
        double p = 0;
        double rate = (n_total > 0) ? (double)n_err / n_total : 0;
        if (rate > 0.10) p += 40; else if (rate > 0.05) p += 20; else if (rate > 0.01) p += 10;
        if (last_z > cfg_.anomaly_threshold) p += 30; else if (last_z > cfg_.anomaly_threshold * 2.0 / 3.0) p += 15;
        for (auto it = groups.begin(); it != groups.end(); ++it)
            if (it->second.trending) p += 5;
        return std::max(0, std::min(100, (int)(100 - p)));
    }

    int compute_health_with_trends() const {
        // Count trending groups without mutating them
        time_t now = std::time(nullptr), r5 = now - 300, r10 = now - 600;
        std::unordered_map<std::string, std::pair<int,int>> counts;
        ring.each([&](const Entry& e) {
            if (e.level < WARN) return;
            if (e.timestamp >= r5) counts[e.signature].first++;
            else if (e.timestamp >= r10) counts[e.signature].second++;
        });
        int trending_count = 0;
        for (auto it = groups.begin(); it != groups.end(); ++it) {
            auto ci = counts.find(it->first);
            int rc = ci != counts.end() ? ci->second.first : 0;
            int pc = ci != counts.end() ? ci->second.second : 0;
            if (rc > pc * 1.5 && rc >= 3) trending_count++;
        }
        double p = 0;
        double rate = (n_total > 0) ? (double)n_err / n_total : 0;
        if (rate > 0.10) p += 40; else if (rate > 0.05) p += 20; else if (rate > 0.01) p += 10;
        if (last_z > cfg_.anomaly_threshold) p += 30; else if (last_z > cfg_.anomaly_threshold * 2.0 / 3.0) p += 15;
        p += trending_count * 5;
        return std::max(0, std::min(100, (int)(100 - p)));
    }

    static std::string esc_persist(const std::string& s) {
        std::string o; o.reserve(s.size());
        for (char c : s) {
            if (c == '\x01') o += "\x01\x01";
            else if (c == '\n') o += "\x01n";
            else o += c;
        }
        return o;
    }

    static std::string unesc_persist(const std::string& s) {
        std::string o; o.reserve(s.size());
        for (size_t i = 0; i < s.size(); i++) {
            if (s[i] == '\x01' && i + 1 < s.size()) {
                i++;
                if (s[i] == '\x01') o += '\x01';
                else if (s[i] == 'n') o += '\n';
                else { o += '\x01'; o += s[i]; }
            } else {
                o += s[i];
            }
        }
        return o;
    }

    void do_group(const Entry& e) {
        auto& g = groups[e.signature];
        if (!g.count) { g.signature = e.signature; g.sample = e.message; g.first_seen = e.timestamp; g.worst = e.level; }
        g.last_seen = e.timestamp; g.count++;
        if (e.level > g.worst) g.worst = e.level;
        // Prune if too many
        if ((int)groups.size() > cfg_.max_groups) {
            time_t cut = std::time(nullptr) - 3600;
            for (auto it = groups.begin(); it != groups.end(); )
                it = (it->second.count <= 1 && it->second.last_seen < cut) ? groups.erase(it) : std::next(it);
        }
    }

    void take_fingerprint(const std::string& trigger, const Entry& e) {
        // Rate-limit fingerprints
        if (last_fingerprint != 0 && e.timestamp - last_fingerprint < cfg_.fingerprint_cooldown_secs) return;
        last_fingerprint = e.timestamp;

        Fingerprint fp;
        fp.at = e.timestamp;
        fp.trigger = trigger;
        fp.z_score = last_z;
        fp.errors_per_min = err_min.count(to_min(e.timestamp)) ? err_min[to_min(e.timestamp)] : 0;

        fp.health = compute_health();

        // Grab last 20 entries
        int want = 20;
        ring.each([&](const Entry& re) {
            fp.recent_entries.push_back(re);
            if ((int)fp.recent_entries.size() > want)
                fp.recent_entries.erase(fp.recent_entries.begin());
        });

        // Snapshot active error groups
        for (auto it = groups.begin(); it != groups.end(); ++it)
            if (it->second.worst >= WARN) fp.active_errors.push_back(it->second);
        std::sort(fp.active_errors.begin(), fp.active_errors.end(),
                  [](const ErrorGroup& a, const ErrorGroup& b) { return a.count > b.count; });
        if ((int)fp.active_errors.size() > 10) fp.active_errors.resize(10);

        fingerprints.push_back(fp);
        if ((int)fingerprints.size() > cfg_.max_fingerprints)
            fingerprints.erase(fingerprints.begin());
    }

    struct PendingCallbacks {
        bool has_entry = false;
        Entry entry;
        std::function<void(const Entry&)> entry_cb;
        std::vector<Anomaly> anomalies;
        std::function<void(const Anomaly&)> anomaly_cb;
        bool has_evict = false;
        Entry evict_entry;
        std::function<void(const Entry&)> evict_cb;
    };

    void do_anomaly(const Entry& e, PendingCallbacks& pending) {
        time_t m = to_min(e.timestamp);
        err_min[m]++;
        time_t prev = m - 60;
        auto it = err_min.find(prev);
        if (it != err_min.end()) { ema.push((double)it->second); zscore.push((double)it->second); }
        if (zscore.samples() >= 5) {
            last_z = zscore.score((double)err_min[m]);
            if (last_z > cfg_.anomaly_threshold && err_min[m] >= 3) {
                Anomaly a; a.type = "spike"; a.score = std::min(1.0, last_z / 10.0); a.at = e.timestamp;
                std::ostringstream d; d << "Error spike: " << err_min[m] << "/min (z=" << std::fixed << std::setprecision(1) << last_z << ")";
                a.description = d.str();
                take_fingerprint(a.description, e);
                pending.anomalies.push_back(a);
            }
        }
        // Prune old buckets
        time_t old = m - 7200;
        while (!err_min.empty() && err_min.begin()->first < old) err_min.erase(err_min.begin());
    }

    void do_correlate(const Entry& e) {
        time_t now = e.timestamp;
        while (!recent_sigs.empty() && recent_sigs.front().first < now - cfg_.correlation_window_secs)
            recent_sigs.pop_front();
        for (auto& rs : recent_sigs)
            if (rs.second != e.signature) co[rs.second][e.signature]++;
        recent_sigs.push_back({now, e.signature});
        sig_n[e.signature]++;
    }

    void do_escalation(const Entry& e, PendingCallbacks& pending) {
        auto it = sig_worst.find(e.signature);
        if (it == sig_worst.end()) { sig_worst[e.signature] = e.level; return; }
        if (e.level > it->second) {
            if (it->second <= WARN && e.level >= ERROR) {
                Anomaly a; a.type = "escalation"; a.score = 0.7; a.at = e.timestamp;
                a.description = std::string(level_str(it->second)) + " → " + level_str(e.level) + ": " + e.message;
                take_fingerprint(a.description, e);
                pending.anomalies.push_back(a);
            }
            it->second = e.level;
        }
    }

    void do_sink(const Entry& e) {
        if (!sink_f.is_open() || e.level < sink_lvl) return;
        struct tm tm_buf;
#ifdef _WIN32
        localtime_s(&tm_buf, &e.timestamp);
#else
        localtime_r(&e.timestamp, &tm_buf);
#endif
        struct tm* tm = &tm_buf;
        char ts[32];
        strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", tm);
        sink_f << "[" << ts << "] [" << level_str(e.level) << "] " << e.message;
        if (!e.file.empty()) sink_f << " (" << e.file << ":" << e.line << ")";
        if (!e.error_type.empty()) sink_f << " [" << e.error_type << "]";
        for (auto& kv : e.ctx) sink_f << " " << kv.first << "=" << kv.second;
        sink_f << "\n"; sink_f.flush();
    }

    void do_trends() {
        time_t now = std::time(nullptr), r5 = now - cfg_.trend_window_secs, r10 = now - 2 * cfg_.trend_window_secs;
        std::unordered_map<std::string, std::pair<int,int>> counts; // recent, previous
        ring.each([&](const Entry& e) {
            if (e.level < WARN) return;
            if (e.timestamp >= r5) counts[e.signature].first++;
            else if (e.timestamp >= r10) counts[e.signature].second++;
        });
        for (auto it = groups.begin(); it != groups.end(); ++it) {
            auto& g = it->second;
            auto ci = counts.find(it->first);
            int rc = ci != counts.end() ? ci->second.first : 0;
            int pc = ci != counts.end() ? ci->second.second : 0;
            g.recent = rc; g.previous = pc;
            g.trending = (rc > pc * 1.5 && rc >= 3);
            g.rate = rc / 5.0;
            if (t_first > 0 && t_last > t_first) {
                time_t span = t_last - t_first;
                g.is_new = (g.first_seen >= t_first + (time_t)(span * 0.9) && g.count >= 2);
            }
        }
    }

    PendingCallbacks ingest_locked(Entry& e) {
        PendingCallbacks pending;
        if (cb_evict) {
            const Entry* evicted = ring.next_evict();
            if (evicted) { pending.has_evict = true; pending.evict_entry = *evicted; pending.evict_cb = cb_evict; }
        }
        ring.push(e);
        n_total++;
        if (!t_first) t_first = e.timestamp;
        t_last = e.timestamp;

        switch (e.level) {
            case FATAL: case ERROR: n_err++; break;
            case WARN: n_warn++; break;
            case INFO: n_info++; break;
            case DEBUG: n_debug++; break;
        }

        if (e.level >= WARN) { do_group(e); do_correlate(e); do_escalation(e, pending); }
        if (e.level >= ERROR) do_anomaly(e, pending);

        do_sink(e);
        if (cb_entry) { pending.has_entry = true; pending.entry = e; pending.entry_cb = cb_entry; }
        if (cb_anomaly) pending.anomaly_cb = cb_anomaly;
        return pending;
    }

    void fire_callbacks(PendingCallbacks& pending) {
        static thread_local bool in_evict = false;
        if (pending.has_evict && pending.evict_cb && !in_evict) {
            in_evict = true;
            try { pending.evict_cb(pending.evict_entry); } catch (...) {}
            in_evict = false;
        }
        if (pending.has_entry && pending.entry_cb) {
            try { pending.entry_cb(pending.entry); } catch (...) {}
        }
        if (pending.anomaly_cb) {
            for (auto& a : pending.anomalies) {
                try { pending.anomaly_cb(a); } catch (...) {}
            }
        }
    }

public:
    Engine(Config cfg = {}) : cfg_(cfg), ring(cfg.buffer_size) {}
    explicit Engine(int buf) : Engine(Config{buf}) {}
    Engine(const Engine&) = delete;
    Engine& operator=(const Engine&) = delete;

    // ── LOG ──────────────────────────────────────────────────

    void log(Level lvl, const std::string& msg, const Context& ctx = {},
             const char* file = nullptr, int line = 0) {
        PendingCallbacks pending;
        {
            std::lock_guard<std::shared_mutex> lk(mx);
            Entry e;
            e.level = lvl; e.message = msg; e.ctx = ctx;
            e.signature = detail::normalize(msg);
            e.timestamp = std::time(nullptr);
            if (file) { e.file = file; e.line = line; }
            pending = ingest_locked(e);
        }
        fire_callbacks(pending);
    }

    void capture(const std::exception& ex, const Context& ctx = {},
                 const char* file = nullptr, int line = 0) {
        PendingCallbacks pending;
        {
            std::lock_guard<std::shared_mutex> lk(mx);
            Entry e;
            e.level = ERROR;
            e.message = ex.what();
            e.error_type = detail::demangle(typeid(ex).name());
            e.signature = e.error_type + ": " + detail::normalize(ex.what());
            e.ctx = ctx; e.timestamp = std::time(nullptr);
            if (file) { e.file = file; e.line = line; }
            pending = ingest_locked(e);
        }
        fire_callbacks(pending);
    }

    // ── ASK ──────────────────────────────────────────────────

    int health() const {
        std::shared_lock<std::shared_mutex> lk(mx);
        return compute_health_with_trends();
    }

    bool is_anomaly() const {
        std::shared_lock<std::shared_mutex> lk(mx);
        return last_z > cfg_.anomaly_threshold;
    }

    std::vector<Fingerprint> get_fingerprints() const {
        std::shared_lock<std::shared_mutex> lk(mx);
        return fingerprints;
    }

    std::vector<Entry> errors(int secs = 600) const {
        std::shared_lock<std::shared_mutex> lk(mx);
        std::vector<Entry> r;
        time_t cut = std::time(nullptr) - secs;
        ring.since(cut, [&](const Entry& e) { if (e.level >= ERROR) r.push_back(e); });
        return r;
    }

    std::vector<Entry> search(const std::string& needle, int secs = 3600) const {
        std::shared_lock<std::shared_mutex> lk(mx);
        std::vector<Entry> r;
        time_t cut = std::time(nullptr) - secs;
        ring.since(cut, [&](const Entry& e) {
            if (e.message.find(needle) != std::string::npos) r.push_back(e);
        });
        return r;
    }

    std::vector<Entry> search(const std::string& key, const std::string& val, int secs = 3600) const {
        std::shared_lock<std::shared_mutex> lk(mx);
        std::vector<Entry> r;
        time_t cut = std::time(nullptr) - secs;
        ring.since(cut, [&](const Entry& e) {
            for (auto& kv : e.ctx) if (kv.first == key && kv.second == val) { r.push_back(e); break; }
        });
        return r;
    }

    std::vector<TimePoint> timeseries(int window = 60, int span = 3600) const {
        if (window <= 0) window = 1;
        if (span <= 0) return {};
        std::shared_lock<std::shared_mutex> lk(mx);
        std::map<time_t, TimePoint> bk;
        time_t cut = std::time(nullptr) - span;
        ring.since(cut, [&](const Entry& e) {
            time_t b = e.timestamp - (e.timestamp % window);
            auto& tp = bk[b]; tp.t = b; tp.total++;
            if (e.level >= ERROR) tp.errors++; else if (e.level == WARN) tp.warns++;
        });
        std::vector<TimePoint> r;
        for (auto it = bk.begin(); it != bk.end(); ++it) r.push_back(it->second);
        return r;
    }

    Report audit(int top_n = 10) {
        if (top_n <= 0) top_n = 10;
        std::lock_guard<std::shared_mutex> lk(mx);
        do_trends();
        Report r;
        r.total = n_total; r.errors = n_err; r.warns = n_warn; r.infos = n_info;
        r.error_rate = (n_total > 0) ? (double)n_err / n_total : 0;
        r.span_seconds = (t_last > t_first) ? (int)(t_last - t_first) : 0;
        r.errors_per_min = (r.span_seconds > 60) ? (double)n_err / (r.span_seconds / 60.0) : (double)n_err;
        r.anomaly = last_z > cfg_.anomaly_threshold;

        // Top errors
        for (auto it = groups.begin(); it != groups.end(); ++it)
            if (it->second.worst >= WARN) r.top_errors.push_back(it->second);
        std::sort(r.top_errors.begin(), r.top_errors.end(), [](const ErrorGroup& a, const ErrorGroup& b) {
            return (a.worst != b.worst) ? a.worst > b.worst : a.count > b.count;
        });
        if ((int)r.top_errors.size() > top_n) r.top_errors.resize(top_n);

        // Anomalies
        if (last_z > cfg_.anomaly_threshold) {
            std::ostringstream d; d << "Error spike (z=" << std::fixed << std::setprecision(1) << last_z << ")";
            r.anomalies.push_back({"spike", d.str(), std::min(1.0, last_z / 10.0), t_last});
        }
        for (auto& g : r.top_errors) {
            if (g.is_new) r.anomalies.push_back({"new_error", "New: " + g.sample, 0.6, g.first_seen});
            if (g.trending) {
                r.anomalies.push_back({"trending", "Trending (" + std::to_string(g.previous) + "→" + std::to_string(g.recent) + "): " + g.sample, 0.5, g.last_seen});
            }
        }
        r.anomaly = r.anomaly || !r.anomalies.empty();

        // Correlations
        for (auto a = co.begin(); a != co.end(); ++a) {
            auto cn = sig_n.find(a->first);
            if (cn == sig_n.end() || cn->second < 3) continue;
            for (auto b = a->second.begin(); b != a->second.end(); ++b) {
                double conf = (double)b->second / cn->second;
                if (conf >= 0.3 && b->second >= 3) {
                    Correlation c;
                    c.confidence = conf; c.times = b->second;
                    auto ga = groups.find(a->first), gb = groups.find(b->first);
                    c.error_a = (ga != groups.end()) ? ga->second.sample : a->first;
                    c.error_b = (gb != groups.end()) ? gb->second.sample : b->first;
                    r.correlations.push_back(c);
                }
            }
        }
        std::sort(r.correlations.begin(), r.correlations.end(),
                  [](const Correlation& a, const Correlation& b) { return a.confidence > b.confidence; });

        r.health = compute_health();
        r.fingerprints = fingerprints;

        return r;
    }

    // ── CONFIGURE ────────────────────────────────────────────

    void sink(const std::string& path, Level min = WARN) {
        std::lock_guard<std::shared_mutex> lk(mx);
        sink_lvl = min; sink_f.open(path, std::ios::app);
    }

    void stop_sink() {
        std::lock_guard<std::shared_mutex> lk(mx);
        if (sink_f.is_open()) sink_f.close();
    }

    void on_log(std::function<void(const Entry&)> fn) { std::lock_guard<std::shared_mutex> lk(mx); cb_entry = fn; }
    void on_spike(std::function<void(const Anomaly&)> fn) { std::lock_guard<std::shared_mutex> lk(mx); cb_anomaly = fn; }
    void on_evict(std::function<void(const Entry&)> fn) { std::lock_guard<std::shared_mutex> lk(mx); cb_evict = fn; }

    bool save(const std::string& path) const {
        std::shared_lock<std::shared_mutex> lk(mx);
        std::ofstream f(path, std::ios::binary);
        if (!f) return false;
        f << "anniewatch:1\n";
        ring.each([&](const Entry& e) {
            std::string em = esc_persist(e.message);
            f << e.timestamp << "|" << (int)e.level << "|" << em.size() << "|" << em
              << "|" << e.ctx.size();
            for (auto& kv : e.ctx) {
                std::string ek = esc_persist(kv.first);
                std::string ev = esc_persist(kv.second);
                f << "|" << ek.size() << "|" << ek << "|" << ev.size() << "|" << ev;
            }
            f << "\n";
        });
        return true;
    }

    // Note: on_evict is not fired during load() — this is intentional.
    // load() bulk-loads historical data and eviction callbacks during load
    // don't make practical sense.
    bool load(const std::string& path) {
        std::lock_guard<std::shared_mutex> lk(mx);
        std::ifstream f(path, std::ios::binary);
        if (!f) return false;
        std::string header;
        if (!std::getline(f, header)) return false;
        if (header != "anniewatch:1") return false;
        std::string line;
        while (std::getline(f, line)) {
            if (line.empty()) continue;
            std::istringstream ss(line);
            time_t ts; int lvl, mlen;
            ss >> ts; ss.ignore(1); ss >> lvl; ss.ignore(1); ss >> mlen; ss.ignore(1);
            if (lvl < 0 || lvl > 4) continue;
            if (!ss || mlen < 0 || mlen > 1000000) continue;
            std::string msg(mlen, ' '); ss.read(&msg[0], mlen); ss.ignore(1);
            if (!ss) continue;
            msg = unesc_persist(msg);
            int cn; ss >> cn;
            if (!ss || cn < 0 || cn > 10000) continue;
            Context ctx;
            bool ctx_ok = true;
            for (int i = 0; i < cn; i++) {
                ss.ignore(1); int kl; ss >> kl; ss.ignore(1);
                if (!ss || kl < 0 || kl > 1000000) { ctx_ok = false; break; }
                std::string k(kl, ' '); ss.read(&k[0], kl); ss.ignore(1);
                if (!ss) { ctx_ok = false; break; }
                k = unesc_persist(k);
                int vl; ss >> vl; ss.ignore(1);
                if (!ss || vl < 0 || vl > 1000000) { ctx_ok = false; break; }
                std::string v(vl, ' '); ss.read(&v[0], vl);
                if (!ss) { ctx_ok = false; break; }
                v = unesc_persist(v);
                ctx.push_back({k, v});
            }
            if (!ctx_ok) continue;
            Entry e; e.level = (Level)lvl; e.message = msg; e.ctx = ctx;
            e.signature = detail::normalize(msg); e.timestamp = ts;
            ring.push(e); n_total++;
            if (!t_first || ts < t_first) t_first = ts;
            if (ts > t_last) t_last = ts;
            switch (e.level) {
                case FATAL: case ERROR: n_err++; break;
                case WARN: n_warn++; break;
                case INFO: n_info++; break;
                default: n_debug++; break;
            }
            if (e.level >= WARN) {
                auto& g = groups[e.signature];
                if (!g.count) { g.signature = e.signature; g.sample = e.message; g.first_seen = ts; g.worst = e.level; }
                g.last_seen = ts; g.count++;
                if (e.level > g.worst) g.worst = e.level;
                // Rebuild correlation state
                time_t now = e.timestamp;
                while (!recent_sigs.empty() && recent_sigs.front().first < now - cfg_.correlation_window_secs)
                    recent_sigs.pop_front();
                for (auto& rs : recent_sigs)
                    if (rs.second != e.signature) co[rs.second][e.signature]++;
                recent_sigs.push_back({now, e.signature});
                sig_n[e.signature]++;
                // Rebuild escalation state
                auto wit = sig_worst.find(e.signature);
                if (wit == sig_worst.end()) sig_worst[e.signature] = e.level;
                else if (e.level > wit->second) wit->second = e.level;
            }
            if (e.level >= ERROR) {
                // Rebuild err_min for anomaly detection
                time_t m = e.timestamp - (e.timestamp % 60);
                err_min[m]++;
            }
        }
        return true;
    }

    void reset() {
        std::lock_guard<std::shared_mutex> lk(mx);
        ring = detail::Ring<Entry>(ring.capacity());
        err_min.clear(); groups.clear();
        co.clear(); sig_n.clear(); recent_sigs.clear(); sig_worst.clear();
        n_total = n_err = n_warn = n_info = n_debug = 0;
        t_first = t_last = 0; last_z = 0; last_fingerprint = 0;
        ema = detail::EMA(0.3); zscore = detail::ZScore(60);
        fingerprints.clear();
        cb_entry = nullptr;
        cb_anomaly = nullptr;
        cb_evict = nullptr;
    }

    int total() const { std::shared_lock<std::shared_mutex> lk(mx); return n_total; }
    int error_count() const { std::shared_lock<std::shared_mutex> lk(mx); return n_err; }
    int warn_count() const { std::shared_lock<std::shared_mutex> lk(mx); return n_warn; }
};

// --- Report::json() ---------------------------------------------------

inline std::string Report::json() const {
    auto esc = detail::json_escape;
    std::ostringstream j;
    j << std::fixed << std::setprecision(2);
    j << "{\"health\":" << health << ",\"total\":" << total << ",\"errors\":" << errors
      << ",\"warns\":" << warns << ",\"error_rate\":" << std::setprecision(4) << error_rate
      << ",\"anomaly\":" << (anomaly ? "true" : "false");

    j << ",\"top_errors\":[";
    for (int i = 0; i < (int)top_errors.size(); i++) {
        if (i) j << ",";
        auto& g = top_errors[i];
        j << "{\"count\":" << g.count << ",\"trending\":" << (g.trending ? "true" : "false")
          << ",\"sample\":\"" << esc(g.sample) << "\"}";
    }
    j << "],\"anomalies\":[";
    for (int i = 0; i < (int)anomalies.size(); i++) {
        if (i) j << ",";
        j << "{\"type\":\"" << anomalies[i].type << "\",\"desc\":\"" << esc(anomalies[i].description) << "\"}";
    }
    j << "],\"correlations\":[";
    for (int i = 0; i < (int)correlations.size(); i++) {
        if (i) j << ",";
        j << "{\"a\":\"" << esc(correlations[i].error_a) << "\",\"b\":\"" << esc(correlations[i].error_b)
          << "\",\"confidence\":" << std::setprecision(2) << correlations[i].confidence << "}";
    }
    j << "]}";
    return j.str();
}

// =====================================================================
//  GLOBAL API — 10 functions
// =====================================================================

namespace detail {
    inline Engine& g() { static Engine i; return i; }
}

// LOG
inline void log(Level l, const std::string& m, const Context& c = {},
                const char* f = nullptr, int ln = 0) { detail::g().log(l, m, c, f, ln); }
inline void capture(const std::exception& ex, const Context& c = {},
                    const char* f = nullptr, int ln = 0) { detail::g().capture(ex, c, f, ln); }

// ASK
inline Report audit(int n = 10)                            { return detail::g().audit(n); }
inline int health()                                        { return detail::g().health(); }
inline bool is_anomaly()                                   { return detail::g().is_anomaly(); }
inline std::vector<Fingerprint> fingerprints()             { return detail::g().get_fingerprints(); }
inline std::vector<Entry> errors(int s = 600)              { return detail::g().errors(s); }
inline std::vector<Entry> search(const std::string& q, int s = 3600)                      { return detail::g().search(q, s); }
inline std::vector<Entry> search(const std::string& k, const std::string& v, int s = 3600) { return detail::g().search(k, v, s); }
inline std::vector<TimePoint> timeseries(int w = 60, int s = 3600)                         { return detail::g().timeseries(w, s); }

// CONFIGURE
inline void sink(const std::string& p, Level l = WARN)    { detail::g().sink(p, l); }
inline void stop_sink()                                    { detail::g().stop_sink(); }
inline void on_log(std::function<void(const Entry&)> fn)   { detail::g().on_log(fn); }
inline void on_spike(std::function<void(const Anomaly&)> fn) { detail::g().on_spike(fn); }
inline void on_evict(std::function<void(const Entry&)> fn) { detail::g().on_evict(fn); }
inline bool save(const std::string& p)                     { return detail::g().save(p); }
inline bool load(const std::string& p)                     { return detail::g().load(p); }
inline void reset()                                        { detail::g().reset(); }

// Separate instance
inline Engine create(int buf = 50000)                     { return Engine(buf); }
inline Engine create(Config cfg)                           { return Engine(cfg); }

// =====================================================================
//  TIMER — drop in a scope, auto-logs if slow
// =====================================================================

class Timer {
    std::string name; Context ctx;
    std::chrono::steady_clock::time_point t0;
    int threshold; bool done = false;
public:
    Timer(const std::string& n, int slow_ms = 1000, const Context& c = {})
        : name(n), ctx(c), t0(std::chrono::steady_clock::now()), threshold(slow_ms) {}
    ~Timer() { stop(); }
    int stop() {
        if (done) return 0; done = true;
        int ms = (int)std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        Context c = ctx; c.push_back({"ms", std::to_string(ms)});
        if (ms >= threshold) {
            try { detail::g().log(WARN, name + " slow: " + std::to_string(ms) + "ms", c); }
            catch (...) {}
        }
        return ms;
    }
    int elapsed() const {
        return (int)std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
    }
};

} // namespace annie

// =====================================================================
//  MACROS — optional sugar for source location
// =====================================================================

#define AW(level, msg)       annie::detail::g().log(level, msg, {}, __FILE__, __LINE__)
#define ANNIE_CTX(level, msg, ctx) annie::detail::g().log(level, msg, ctx, __FILE__, __LINE__)
#define ANNIE_CATCH(ex)         annie::detail::g().capture(ex, {}, __FILE__, __LINE__)
#define ANNIE_CATCH_CTX(ex, ctx) annie::detail::g().capture(ex, ctx, __FILE__, __LINE__)

#endif // ANNIEWATCH_H
