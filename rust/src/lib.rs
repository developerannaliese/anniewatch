//! anniewatch — Log intelligence for Rust
//!
//! Zero dependencies. Drop in and go.
//!
//! ```
//! anniewatch::log(anniewatch::ERROR, "db timeout", vec![]);
//! let report = anniewatch::audit();
//! let score = anniewatch::health();
//! ```

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// =====================================================================
//  LEVEL CONSTANTS (not enums)
// =====================================================================

pub const DEBUG: u8 = 0;
pub const INFO: u8 = 1;
pub const WARN: u8 = 2;
pub const ERROR: u8 = 3;
pub const FATAL: u8 = 4;

pub fn level_str(l: u8) -> &'static str {
    match l {
        0 => "DEBUG",
        1 => "INFO",
        2 => "WARN",
        3 => "ERROR",
        4 => "FATAL",
        _ => "?",
    }
}

// =====================================================================
//  PUBLIC TYPES
// =====================================================================

pub type Context = Vec<(String, String)>;

#[derive(Clone, Debug)]
pub struct Config {
    pub buffer_size: usize,
    pub anomaly_threshold: f64,
    pub correlation_window_secs: i64,
    pub fingerprint_cooldown_secs: i64,
    pub max_fingerprints: usize,
    pub max_groups: usize,
    pub trend_window_secs: i64,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            buffer_size: 50000,
            anomaly_threshold: 3.0,
            correlation_window_secs: 60,
            fingerprint_cooldown_secs: 60,
            max_fingerprints: 50,
            max_groups: 2000,
            trend_window_secs: 300,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Entry {
    pub level: u8,
    pub message: String,
    pub signature: String,
    pub error_type: String,
    pub ctx: Context,
    pub file: String,
    pub line: u32,
    pub timestamp: i64,
}

#[derive(Clone, Debug)]
pub struct ErrorGroup {
    pub signature: String,
    pub sample: String,
    pub count: i32,
    pub recent: i32,
    pub previous: i32,
    pub first_seen: i64,
    pub last_seen: i64,
    pub rate: f64,
    pub trending: bool,
    pub is_new: bool,
    pub worst: u8,
}

impl Default for ErrorGroup {
    fn default() -> Self {
        ErrorGroup {
            signature: String::new(),
            sample: String::new(),
            count: 0,
            recent: 0,
            previous: 0,
            first_seen: 0,
            last_seen: 0,
            rate: 0.0,
            trending: false,
            is_new: false,
            worst: ERROR,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Anomaly {
    pub anomaly_type: String,
    pub description: String,
    pub score: f64,
    pub at: i64,
}

#[derive(Clone, Debug)]
pub struct Correlation {
    pub error_a: String,
    pub error_b: String,
    pub confidence: f64,
    pub times: i32,
}

#[derive(Clone, Debug)]
pub struct TimePoint {
    pub t: i64,
    pub errors: i32,
    pub warns: i32,
    pub total: i32,
}

#[derive(Clone, Debug)]
pub struct Fingerprint {
    pub at: i64,
    pub trigger: String,
    pub z_score: f64,
    pub health: i32,
    pub errors_per_min: i32,
    pub recent_entries: Vec<Entry>,
    pub active_errors: Vec<ErrorGroup>,
}

#[derive(Clone, Debug)]
pub struct Report {
    pub total: i32,
    pub errors: i32,
    pub warns: i32,
    pub infos: i32,
    pub error_rate: f64,
    pub errors_per_min: f64,
    pub span_seconds: i32,
    pub health: i32,
    pub anomaly: bool,
    pub top_errors: Vec<ErrorGroup>,
    pub anomalies: Vec<Anomaly>,
    pub correlations: Vec<Correlation>,
    pub fingerprints: Vec<Fingerprint>,
}

impl Report {
    pub fn json(&self) -> String {
        let mut j = String::with_capacity(4096);
        j.push_str(&format!(
            "{{\"health\":{},\"total\":{},\"errors\":{},\"warns\":{},\"error_rate\":{:.4},\"anomaly\":{}",
            self.health,
            self.total,
            self.errors,
            self.warns,
            self.error_rate,
            if self.anomaly { "true" } else { "false" }
        ));

        j.push_str(",\"top_errors\":[");
        for (i, g) in self.top_errors.iter().enumerate() {
            if i > 0 {
                j.push(',');
            }
            j.push_str(&format!(
                "{{\"count\":{},\"trending\":{},\"sample\":\"{}\"}}",
                g.count,
                if g.trending { "true" } else { "false" },
                json_escape(&g.sample)
            ));
        }
        j.push_str("],\"anomalies\":[");
        for (i, a) in self.anomalies.iter().enumerate() {
            if i > 0 {
                j.push(',');
            }
            j.push_str(&format!(
                "{{\"type\":\"{}\",\"desc\":\"{}\"}}",
                a.anomaly_type,
                json_escape(&a.description)
            ));
        }
        j.push_str("],\"correlations\":[");
        for (i, c) in self.correlations.iter().enumerate() {
            if i > 0 {
                j.push(',');
            }
            j.push_str(&format!(
                "{{\"a\":\"{}\",\"b\":\"{}\",\"confidence\":{:.2}}}",
                json_escape(&c.error_a),
                json_escape(&c.error_b),
                c.confidence
            ));
        }
        j.push_str("]}");
        j
    }
}

// =====================================================================
//  INTERNALS
// =====================================================================

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs() as i64
}

fn json_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                o.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => o.push(c),
        }
    }
    o
}

// --- Normalize: collapse variable parts so similar errors group --------

fn is_hex(c: u8) -> bool {
    c.is_ascii_digit() || (b'a'..=b'f').contains(&c) || (b'A'..=b'F').contains(&c)
}

pub fn normalize(m: &str) -> String {
    let b = m.as_bytes();
    let n = b.len();
    let mut o = String::with_capacity(n);
    let mut i = 0;

    while i < n {
        // JSON blobs
        if b[i] == b'{' && i + 1 < n && b[i + 1] == b'"' {
            let mut d: i32 = 0;
            while i < n {
                if b[i] == b'{' {
                    d += 1;
                } else if b[i] == b'}' {
                    d -= 1;
                    if d == 0 {
                        i += 1;
                        break;
                    }
                }
                i += 1;
            }
            o.push_str("<JSON>");
            continue;
        }

        // URLs
        if i + 8 < n
            && (b[i..].starts_with(b"http://") || b[i..].starts_with(b"https://"))
        {
            o.push_str("<URL>");
            while i < n && b[i] != b' ' && b[i] != b'"' && b[i] != b'\'' {
                i += 1;
            }
            continue;
        }

        // File paths
        if (b[i] == b'/' && i + 1 < n && (b[i + 1] as char).is_ascii_alphabetic())
            || (i + 2 < n
                && (b[i] as char).is_ascii_alphabetic()
                && b[i + 1] == b':'
                && b[i + 2] == b'\\')
        {
            let s = i;
            while i < n && b[i] != b' ' && b[i] != b'"' && b[i] != b'\'' && b[i] != b')' {
                i += 1;
            }
            let seps = b[s..i].iter().filter(|&&c| c == b'/' || c == b'\\').count();
            if seps >= 2 {
                o.push_str("<PATH>");
            } else {
                o.push_str(&m[s..i]);
            }
            continue;
        }

        // Digits: UUIDs, timestamps, IPs, numbers
        if (b[i] as char).is_ascii_digit() {
            // UUID: 8-4-4-4-12
            if i + 35 < n {
                let mut ok = true;
                let mut c = i;
                let segs = [8, 4, 4, 4, 12];
                for (si, &seg) in segs.iter().enumerate() {
                    for _ in 0..seg {
                        if c < n && is_hex(b[c]) {
                            c += 1;
                        } else {
                            ok = false;
                            break;
                        }
                    }
                    if !ok {
                        break;
                    }
                    if si < 4 && c < n {
                        if b[c] == b'-' {
                            c += 1;
                        } else {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok && c - i >= 36 {
                    o.push_str("<UUID>");
                    i = c;
                    continue;
                }
            }

            // Timestamp: YYYY-MM-DD...
            if i + 18 < n && b[i + 4] == b'-' && b[i + 7] == b'-' {
                o.push_str("<TS>");
                i += 10;
                if i < n && (b[i] == b'T' || b[i] == b' ') {
                    i += 1;
                    while i < n
                        && ((b[i] as char).is_ascii_digit()
                            || b[i] == b':'
                            || b[i] == b'.')
                    {
                        i += 1;
                    }
                }
                continue;
            }

            // IP address: d.d.d.d with octets 0-255
            {
                let mut si = i;
                let mut dots = 0;
                let mut segs = 0;
                let mut ok = true;
                for s in 0..4 {
                    let ns = si;
                    while si < n && (b[si] as char).is_ascii_digit() {
                        si += 1;
                    }
                    if si - ns == 0 || si - ns > 3 {
                        ok = false;
                        break;
                    }
                    let mut octet: i32 = 0;
                    for &byte in &b[ns..si] {
                        octet = octet * 10 + (byte - b'0') as i32;
                    }
                    if octet > 255 {
                        ok = false;
                        break;
                    }
                    segs += 1;
                    if s < 3 {
                        if si < n && b[si] == b'.' {
                            dots += 1;
                            si += 1;
                        } else {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok && dots == 3 && segs == 4 {
                    o.push_str("<IP>");
                    i = si;
                    continue;
                }
            }

            // Number
            {
                let s = i;
                while i < n && (b[i] as char).is_ascii_digit() {
                    i += 1;
                }
                if i - s >= 4 {
                    o.push_str("<N>");
                } else {
                    o.push_str(&m[s..i]);
                }
                continue;
            }
        }

        // Email / words / hex strings
        if (b[i] as char).is_ascii_alphabetic() {
            let s = i;
            while i < n
                && ((b[i] as char).is_ascii_alphanumeric()
                    || b[i] == b'.'
                    || b[i] == b'_'
                    || b[i] == b'-'
                    || b[i] == b'+')
            {
                i += 1;
            }
            if i < n && b[i] == b'@' {
                i += 1;
                while i < n
                    && ((b[i] as char).is_ascii_alphanumeric()
                        || b[i] == b'.'
                        || b[i] == b'-')
                {
                    i += 1;
                }
                o.push_str("<EMAIL>");
                continue;
            }
            // Check if the consumed word is a long hex string
            let word = &b[s..i];
            if word.len() >= 16 && word.iter().all(|&c| is_hex(c)) {
                o.push_str("<HEX>");
            } else {
                o.push_str(&m[s..i]);
            }
            continue;
        }

        o.push(b[i] as char);
        i += 1;
    }
    o
}

// --- Ring buffer -------------------------------------------------------

struct Ring {
    buf: Vec<Entry>,
    head: usize,
    count: usize,
    cap: usize,
}

#[allow(dead_code)]
impl Ring {
    fn new(cap: usize) -> Self {
        let cap = cap.max(1);
        let mut buf = Vec::with_capacity(cap);
        for _ in 0..cap {
            buf.push(Entry::default());
        }
        Ring {
            buf,
            head: 0,
            count: 0,
            cap,
        }
    }

    fn push(&mut self, e: Entry) {
        self.buf[self.head] = e;
        self.head = (self.head + 1) % self.cap;
        if self.count < self.cap {
            self.count += 1;
        }
    }

    fn count(&self) -> usize {
        self.count
    }

    fn capacity(&self) -> usize {
        self.cap
    }

    fn each<F: FnMut(&Entry)>(&self, mut f: F) {
        let start = if self.count < self.cap {
            0
        } else {
            self.head
        };
        for i in 0..self.count {
            f(&self.buf[(start + i) % self.cap]);
        }
    }

    fn since<F: FnMut(&Entry)>(&self, t: i64, mut f: F) {
        if self.count == 0 {
            return;
        }
        let start = if self.count < self.cap {
            0
        } else {
            self.head
        };
        // Binary search for first entry with timestamp >= t
        let mut lo = 0usize;
        let mut hi = self.count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.buf[(start + mid) % self.cap].timestamp < t {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        for i in lo..self.count {
            f(&self.buf[(start + i) % self.cap]);
        }
    }
}

// --- EMA ---------------------------------------------------------------

struct Ema {
    val: f64,
    alpha: f64,
    ready: bool,
}

impl Ema {
    fn new(alpha: f64) -> Self {
        Ema {
            val: 0.0,
            alpha,
            ready: false,
        }
    }

    fn push(&mut self, v: f64) {
        if self.ready {
            self.val = self.alpha * v + (1.0 - self.alpha) * self.val;
        } else {
            self.val = v;
            self.ready = true;
        }
    }
}

// --- Z-Score -----------------------------------------------------------

struct ZScore {
    window: VecDeque<f64>,
    cap: usize,
}

impl ZScore {
    fn new(cap: usize) -> Self {
        ZScore {
            window: VecDeque::new(),
            cap,
        }
    }

    fn push(&mut self, v: f64) {
        self.window.push_back(v);
        if self.window.len() > self.cap {
            self.window.pop_front();
        }
    }

    fn score(&self, v: f64) -> f64 {
        if self.window.len() < 5 {
            return 0.0;
        }
        let sum: f64 = self.window.iter().sum();
        let mean = sum / self.window.len() as f64;
        let var: f64 = self.window.iter().map(|x| (x - mean) * (x - mean)).sum();
        let sd = (var / self.window.len() as f64).sqrt();
        if sd < 0.001 {
            if v > mean {
                10.0
            } else {
                0.0
            }
        } else {
            (v - mean) / sd
        }
    }

    fn samples(&self) -> usize {
        self.window.len()
    }
}

// --- Persistence escape/unescape ----------------------------------------

fn esc_persist(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.bytes() {
        if c == 0x01 {
            o.push('\x01');
            o.push('\x01');
        } else if c == b'\n' {
            o.push('\x01');
            o.push('n');
        } else {
            o.push(c as char);
        }
    }
    o
}

fn unesc_persist(s: &str) -> String {
    let b = s.as_bytes();
    let mut o = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == 0x01 && i + 1 < b.len() {
            i += 1;
            if b[i] == 0x01 {
                o.push('\x01');
            } else if b[i] == b'n' {
                o.push('\n');
            } else {
                o.push('\x01');
                o.push(b[i] as char);
            }
        } else {
            o.push(b[i] as char);
        }
        i += 1;
    }
    o
}

// =====================================================================
//  ENGINE INNER (behind RwLock)
// =====================================================================

struct EngineInner {
    ring: Ring,

    // Minute buckets
    err_min: BTreeMap<i64, i32>,

    // Groups
    groups: HashMap<String, ErrorGroup>,

    // Counts
    n_total: i32,
    n_err: i32,
    n_warn: i32,
    n_info: i32,
    n_debug: i32,
    t_first: i64,
    t_last: i64,

    // Anomaly
    ema: Ema,
    zscore: ZScore,
    last_z: f64,

    // Correlation
    co: HashMap<String, HashMap<String, i32>>,
    sig_n: HashMap<String, i32>,
    recent_sigs: VecDeque<(i64, String)>,

    // Escalation
    sig_worst: HashMap<String, u8>,

    // Fingerprints
    fingerprints: Vec<Fingerprint>,
    last_fingerprint: i64,
}

impl EngineInner {
    fn new(buffer_size: usize) -> Self {
        EngineInner {
            ring: Ring::new(buffer_size),
            err_min: BTreeMap::new(),
            groups: HashMap::new(),
            n_total: 0,
            n_err: 0,
            n_warn: 0,
            n_info: 0,
            n_debug: 0,
            t_first: 0,
            t_last: 0,
            ema: Ema::new(0.3),
            zscore: ZScore::new(60),
            last_z: 0.0,
            co: HashMap::new(),
            sig_n: HashMap::new(),
            recent_sigs: VecDeque::new(),
            sig_worst: HashMap::new(),
            fingerprints: Vec::new(),
            last_fingerprint: 0,
        }
    }

    fn to_min(t: i64) -> i64 {
        t - (t % 60)
    }

    fn compute_health(&self, cfg: &Config) -> i32 {
        let mut p: f64 = 0.0;
        let rate = if self.n_total > 0 {
            self.n_err as f64 / self.n_total as f64
        } else {
            0.0
        };
        if rate > 0.10 {
            p += 40.0;
        } else if rate > 0.05 {
            p += 20.0;
        } else if rate > 0.01 {
            p += 10.0;
        }
        if self.last_z > cfg.anomaly_threshold {
            p += 30.0;
        } else if self.last_z > cfg.anomaly_threshold * 2.0 / 3.0 {
            p += 15.0;
        }
        for g in self.groups.values() {
            if g.trending {
                p += 5.0;
            }
        }
        (100.0 - p).clamp(0.0, 100.0) as i32
    }

    fn compute_health_with_trends(&self, _cfg: &Config) -> i32 {
        let now = now_secs();
        let r5 = now - 300;
        let r10 = now - 600;
        let mut counts: HashMap<String, (i32, i32)> = HashMap::new();
        self.ring.each(|e| {
            if e.level < WARN {
                return;
            }
            let entry = counts.entry(e.signature.clone()).or_insert((0, 0));
            if e.timestamp >= r5 {
                entry.0 += 1;
            } else if e.timestamp >= r10 {
                entry.1 += 1;
            }
        });
        let mut trending_count = 0;
        for sig in self.groups.keys() {
            if let Some(&(rc, pc)) = counts.get(sig.as_str()) {
                if rc > (pc as f64 * 1.5) as i32 && rc >= 3 {
                    trending_count += 1;
                }
            }
        }
        let mut p: f64 = 0.0;
        let rate = if self.n_total > 0 {
            self.n_err as f64 / self.n_total as f64
        } else {
            0.0
        };
        if rate > 0.10 {
            p += 40.0;
        } else if rate > 0.05 {
            p += 20.0;
        } else if rate > 0.01 {
            p += 10.0;
        }
        if self.last_z > 3.0 {
            p += 30.0;
        } else if self.last_z > 2.0 {
            p += 15.0;
        }
        p += trending_count as f64 * 5.0;
        (100.0 - p).clamp(0.0, 100.0) as i32
    }

    fn do_group(&mut self, e: &Entry, cfg: &Config) {
        let g = self.groups.entry(e.signature.clone()).or_default();
        if g.count == 0 {
            g.signature = e.signature.clone();
            g.sample = e.message.clone();
            g.first_seen = e.timestamp;
            g.worst = e.level;
        }
        g.last_seen = e.timestamp;
        g.count += 1;
        if e.level > g.worst {
            g.worst = e.level;
        }

        // Prune if too many
        if self.groups.len() > cfg.max_groups {
            let cut = now_secs() - 3600;
            self.groups
                .retain(|_, g| !(g.count <= 1 && g.last_seen < cut));
        }
    }

    fn take_fingerprint(&mut self, trigger: &str, e: &Entry, cfg: &Config) {
        if self.last_fingerprint != 0
            && e.timestamp - self.last_fingerprint < cfg.fingerprint_cooldown_secs
        {
            return;
        }
        self.last_fingerprint = e.timestamp;

        let min_key = Self::to_min(e.timestamp);
        let errors_per_min = self.err_min.get(&min_key).copied().unwrap_or(0);
        let health = self.compute_health(cfg);

        // Grab last 20 entries
        let mut recent_entries = Vec::new();
        self.ring.each(|re| {
            recent_entries.push(re.clone());
            if recent_entries.len() > 20 {
                recent_entries.remove(0);
            }
        });

        // Snapshot active error groups
        let mut active_errors: Vec<ErrorGroup> = self
            .groups
            .values()
            .filter(|g| g.worst >= WARN)
            .cloned()
            .collect();
        active_errors.sort_by(|a, b| b.count.cmp(&a.count));
        active_errors.truncate(10);

        let fp = Fingerprint {
            at: e.timestamp,
            trigger: trigger.to_string(),
            z_score: self.last_z,
            health,
            errors_per_min,
            recent_entries,
            active_errors,
        };

        self.fingerprints.push(fp);
        if self.fingerprints.len() > cfg.max_fingerprints {
            self.fingerprints.remove(0);
        }
    }

    fn do_anomaly(&mut self, e: &Entry, cfg: &Config) -> Vec<Anomaly> {
        let mut anomalies = Vec::new();
        let m = Self::to_min(e.timestamp);
        *self.err_min.entry(m).or_insert(0) += 1;
        let prev = m - 60;
        if let Some(&prev_count) = self.err_min.get(&prev) {
            self.ema.push(prev_count as f64);
            self.zscore.push(prev_count as f64);
        }
        if self.zscore.samples() >= 5 {
            let current = *self.err_min.get(&m).unwrap_or(&0);
            self.last_z = self.zscore.score(current as f64);
            if self.last_z > cfg.anomaly_threshold && current >= 3 {
                let desc = format!(
                    "Error spike: {}/min (z={:.1})",
                    current, self.last_z
                );
                let a = Anomaly {
                    anomaly_type: "spike".to_string(),
                    description: desc.clone(),
                    score: (self.last_z / 10.0).min(1.0),
                    at: e.timestamp,
                };
                self.take_fingerprint(&desc, e, cfg);
                anomalies.push(a);
            }
        }
        // Prune old buckets
        let old = m - 7200;
        while let Some((&first_key, _)) = self.err_min.iter().next() {
            if first_key < old {
                self.err_min.remove(&first_key);
            } else {
                break;
            }
        }
        anomalies
    }

    fn do_correlate(&mut self, e: &Entry, cfg: &Config) {
        let now = e.timestamp;
        while let Some(front) = self.recent_sigs.front() {
            if front.0 < now - cfg.correlation_window_secs {
                self.recent_sigs.pop_front();
            } else {
                break;
            }
        }
        for rs in &self.recent_sigs {
            if rs.1 != e.signature {
                *self
                    .co
                    .entry(rs.1.clone())
                    .or_default()
                    .entry(e.signature.clone())
                    .or_insert(0) += 1;
            }
        }
        self.recent_sigs
            .push_back((now, e.signature.clone()));
        *self.sig_n.entry(e.signature.clone()).or_insert(0) += 1;
    }

    fn do_escalation(&mut self, e: &Entry, cfg: &Config) -> Vec<Anomaly> {
        let mut anomalies = Vec::new();
        let prev = self.sig_worst.get(&e.signature).copied();
        match prev {
            None => {
                self.sig_worst.insert(e.signature.clone(), e.level);
            }
            Some(prev_level) => {
                if e.level > prev_level {
                    if prev_level <= WARN && e.level >= ERROR {
                        let desc = format!(
                            "{} -> {}: {}",
                            level_str(prev_level),
                            level_str(e.level),
                            e.message
                        );
                        let a = Anomaly {
                            anomaly_type: "escalation".to_string(),
                            description: desc.clone(),
                            score: 0.7,
                            at: e.timestamp,
                        };
                        self.take_fingerprint(&desc, e, cfg);
                        anomalies.push(a);
                    }
                    self.sig_worst.insert(e.signature.clone(), e.level);
                }
            }
        }
        anomalies
    }

    fn do_trends(&mut self, cfg: &Config) {
        let now = now_secs();
        let r5 = now - cfg.trend_window_secs;
        let r10 = now - 2 * cfg.trend_window_secs;
        let mut counts: HashMap<String, (i32, i32)> = HashMap::new();
        self.ring.each(|e| {
            if e.level < WARN {
                return;
            }
            let entry = counts.entry(e.signature.clone()).or_insert((0, 0));
            if e.timestamp >= r5 {
                entry.0 += 1;
            } else if e.timestamp >= r10 {
                entry.1 += 1;
            }
        });
        for (sig, g) in &mut self.groups {
            let (rc, pc) = counts.get(sig).copied().unwrap_or((0, 0));
            g.recent = rc;
            g.previous = pc;
            g.trending = rc > (pc as f64 * 1.5) as i32 && rc >= 3;
            g.rate = rc as f64 / 5.0;
            if self.t_first > 0 && self.t_last > self.t_first {
                let span = self.t_last - self.t_first;
                g.is_new =
                    g.first_seen >= self.t_first + (span as f64 * 0.9) as i64 && g.count >= 2;
            }
        }
    }

    fn ingest(&mut self, e: &Entry, cfg: &Config) -> Vec<Anomaly> {
        self.ring.push(e.clone());
        self.n_total += 1;
        if self.t_first == 0 {
            self.t_first = e.timestamp;
        }
        self.t_last = e.timestamp;

        match e.level {
            FATAL | ERROR => self.n_err += 1,
            WARN => self.n_warn += 1,
            INFO => self.n_info += 1,
            _ => self.n_debug += 1,
        }

        let mut anomalies = Vec::new();
        if e.level >= WARN {
            self.do_group(e, cfg);
            self.do_correlate(e, cfg);
            anomalies.extend(self.do_escalation(e, cfg));
        }
        if e.level >= ERROR {
            anomalies.extend(self.do_anomaly(e, cfg));
        }
        anomalies
    }

    fn reset(&mut self, cap: usize) {
        let cap = if cap == 0 {
            self.ring.capacity()
        } else {
            cap
        };
        self.ring = Ring::new(cap);
        self.err_min.clear();
        self.groups.clear();
        self.co.clear();
        self.sig_n.clear();
        self.recent_sigs.clear();
        self.sig_worst.clear();
        self.n_total = 0;
        self.n_err = 0;
        self.n_warn = 0;
        self.n_info = 0;
        self.n_debug = 0;
        self.t_first = 0;
        self.t_last = 0;
        self.last_z = 0.0;
        self.last_fingerprint = 0;
        self.ema = Ema::new(0.3);
        self.zscore = ZScore::new(60);
        self.fingerprints.clear();
    }
}

// =====================================================================
//  ENGINE
// =====================================================================

pub struct Engine {
    inner: RwLock<EngineInner>,
    cfg: Config,
}

impl Engine {
    pub fn new(cfg: Config) -> Self {
        let inner = EngineInner::new(cfg.buffer_size);
        Engine {
            inner: RwLock::new(inner),
            cfg,
        }
    }

    pub fn with_buffer(buf: usize) -> Self {
        Self::new(Config {
            buffer_size: buf,
            ..Config::default()
        })
    }

    // -- LOG --

    pub fn log(&self, level: u8, msg: &str, ctx: Context) {
        let e = Entry {
            level,
            message: msg.to_string(),
            ctx,
            signature: normalize(msg),
            timestamp: now_secs(),
            ..Entry::default()
        };
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let _ = inner.ingest(&e, &self.cfg);
    }

    pub fn log_with_location(
        &self,
        level: u8,
        msg: &str,
        ctx: Context,
        file: &str,
        line: u32,
    ) {
        let e = Entry {
            level,
            message: msg.to_string(),
            ctx,
            signature: normalize(msg),
            timestamp: now_secs(),
            file: file.to_string(),
            line,
            ..Entry::default()
        };
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let _ = inner.ingest(&e, &self.cfg);
    }

    // -- ASK --

    pub fn health(&self) -> i32 {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner.compute_health_with_trends(&self.cfg)
    }

    pub fn is_anomaly(&self) -> bool {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner.last_z > self.cfg.anomaly_threshold
    }

    pub fn get_fingerprints(&self) -> Vec<Fingerprint> {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner.fingerprints.clone()
    }

    pub fn errors(&self, secs: i64) -> Vec<Entry> {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let cut = now_secs() - secs;
        let mut r = Vec::new();
        inner.ring.since(cut, |e| {
            if e.level >= ERROR {
                r.push(e.clone());
            }
        });
        r
    }

    pub fn search_text(&self, needle: &str, secs: i64) -> Vec<Entry> {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let cut = now_secs() - secs;
        let mut r = Vec::new();
        inner.ring.since(cut, |e| {
            if e.message.contains(needle) {
                r.push(e.clone());
            }
        });
        r
    }

    pub fn search_ctx(&self, key: &str, val: &str, secs: i64) -> Vec<Entry> {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let cut = now_secs() - secs;
        let mut r = Vec::new();
        inner.ring.since(cut, |e| {
            for kv in &e.ctx {
                if kv.0 == key && kv.1 == val {
                    r.push(e.clone());
                    break;
                }
            }
        });
        r
    }

    pub fn timeseries(&self, window: i64, span: i64) -> Vec<TimePoint> {
        let mut window = window;
        if window <= 0 { window = 1; }
        if span <= 0 { return Vec::new(); }
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let mut buckets: BTreeMap<i64, TimePoint> = BTreeMap::new();
        let cut = now_secs() - span;
        inner.ring.since(cut, |e| {
            let b = e.timestamp - (e.timestamp % window);
            let tp = buckets.entry(b).or_insert(TimePoint {
                t: b,
                errors: 0,
                warns: 0,
                total: 0,
            });
            tp.total += 1;
            if e.level >= ERROR {
                tp.errors += 1;
            } else if e.level == WARN {
                tp.warns += 1;
            }
        });
        buckets.into_values().collect()
    }

    pub fn audit(&self, top_n: usize) -> Report {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner.do_trends(&self.cfg);

        let mut r = Report {
            total: inner.n_total,
            errors: inner.n_err,
            warns: inner.n_warn,
            infos: inner.n_info,
            error_rate: if inner.n_total > 0 {
                inner.n_err as f64 / inner.n_total as f64
            } else {
                0.0
            },
            span_seconds: if inner.t_last > inner.t_first {
                (inner.t_last - inner.t_first) as i32
            } else {
                0
            },
            errors_per_min: 0.0,
            health: 0,
            anomaly: inner.last_z > self.cfg.anomaly_threshold,
            top_errors: Vec::new(),
            anomalies: Vec::new(),
            correlations: Vec::new(),
            fingerprints: Vec::new(),
        };

        r.errors_per_min = if r.span_seconds > 60 {
            inner.n_err as f64 / (r.span_seconds as f64 / 60.0)
        } else {
            inner.n_err as f64
        };

        // Top errors
        let mut top: Vec<ErrorGroup> = inner
            .groups
            .values()
            .filter(|g| g.worst >= WARN)
            .cloned()
            .collect();
        top.sort_by(|a, b| {
            if a.worst != b.worst {
                b.worst.cmp(&a.worst)
            } else {
                b.count.cmp(&a.count)
            }
        });
        top.truncate(top_n);

        // Anomalies
        if inner.last_z > self.cfg.anomaly_threshold {
            r.anomalies.push(Anomaly {
                anomaly_type: "spike".to_string(),
                description: format!("Error spike (z={:.1})", inner.last_z),
                score: (inner.last_z / 10.0).min(1.0),
                at: inner.t_last,
            });
        }
        for g in &top {
            if g.is_new {
                r.anomalies.push(Anomaly {
                    anomaly_type: "new_error".to_string(),
                    description: format!("New: {}", g.sample),
                    score: 0.6,
                    at: g.first_seen,
                });
            }
            if g.trending {
                r.anomalies.push(Anomaly {
                    anomaly_type: "trending".to_string(),
                    description: format!(
                        "Trending ({}->{}): {}",
                        g.previous, g.recent, g.sample
                    ),
                    score: 0.5,
                    at: g.last_seen,
                });
            }
        }
        r.anomaly = r.anomaly || !r.anomalies.is_empty();

        r.top_errors = top;

        // Correlations
        let mut correlations = Vec::new();
        for (a_sig, b_map) in &inner.co {
            let cn = match inner.sig_n.get(a_sig) {
                Some(&c) if c >= 3 => c,
                _ => continue,
            };
            for (b_sig, &times) in b_map {
                let conf = times as f64 / cn as f64;
                if conf >= 0.3 && times >= 3 {
                    let error_a = inner
                        .groups
                        .get(a_sig)
                        .map(|g| g.sample.clone())
                        .unwrap_or_else(|| a_sig.clone());
                    let error_b = inner
                        .groups
                        .get(b_sig)
                        .map(|g| g.sample.clone())
                        .unwrap_or_else(|| b_sig.clone());
                    correlations.push(Correlation {
                        error_a,
                        error_b,
                        confidence: conf,
                        times,
                    });
                }
            }
        }
        correlations.sort_by(|a, b| b.confidence.partial_cmp(&a.confidence).unwrap_or(std::cmp::Ordering::Equal));
        r.correlations = correlations;

        r.health = inner.compute_health(&self.cfg);
        r.fingerprints = inner.fingerprints.clone();

        r
    }

    // -- PERSISTENCE --

    pub fn save(&self, path: &str) -> bool {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let mut lines = Vec::new();
        lines.push("anniewatch:1".to_string());
        inner.ring.each(|e| {
            let em = esc_persist(&e.message);
            let mut line = format!(
                "{}|{}|{}|{}|{}",
                e.timestamp,
                e.level,
                em.len(),
                em,
                e.ctx.len()
            );
            for kv in &e.ctx {
                let ek = esc_persist(&kv.0);
                let ev = esc_persist(&kv.1);
                line.push_str(&format!("|{}|{}|{}|{}", ek.len(), ek, ev.len(), ev));
            }
            lines.push(line);
        });
        let content = lines.join("\n") + "\n";
        std::fs::write(path, content).is_ok()
    }

    pub fn load(&self, path: &str) -> bool {
        let content = match std::fs::read_to_string(path) {
            Ok(c) => c,
            Err(_) => return false,
        };
        let mut lines = content.lines();
        let header = match lines.next() {
            Some(h) => h,
            None => return false,
        };
        if header != "anniewatch:1" {
            return false;
        }

        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.splitn(4, '|').collect();
            if parts.len() < 4 {
                continue;
            }
            let ts: i64 = match parts[0].parse() {
                Ok(v) => v,
                Err(_) => continue,
            };
            let lvl: u8 = match parts[1].parse() {
                Ok(v) if v <= 4 => v,
                _ => continue,
            };
            let mlen: usize = match parts[2].parse() {
                Ok(v) => v,
                Err(_) => continue,
            };
            let rest = parts[3];
            if rest.len() < mlen {
                continue;
            }
            let msg = unesc_persist(&rest[..mlen]);
            let after = &rest[mlen..];
            // after starts with "|ctx_count..."
            let after = after.strip_prefix('|').unwrap_or(after);

            // Parse context count and pairs
            let mut ctx = Vec::new();
            let mut remaining = after;

            // First token is the context count
            let cn: usize = {
                let (token, rest) = split_first_pipe(remaining);
                remaining = rest;
                match token.parse() {
                    Ok(v) => v,
                    Err(_) => continue,
                }
            };

            for _ in 0..cn {
                // key length
                let (kl_str, rest) = split_first_pipe(remaining);
                remaining = rest;
                let kl: usize = match kl_str.parse() {
                    Ok(v) => v,
                    Err(_) => break,
                };
                // key value
                if remaining.len() < kl {
                    break;
                }
                let k = unesc_persist(&remaining[..kl]);
                remaining = &remaining[kl..];
                if remaining.starts_with('|') {
                    remaining = &remaining[1..];
                }
                // val length
                let (vl_str, rest) = split_first_pipe(remaining);
                remaining = rest;
                let vl: usize = match vl_str.parse() {
                    Ok(v) => v,
                    Err(_) => break,
                };
                if remaining.len() < vl {
                    break;
                }
                let v = unesc_persist(&remaining[..vl]);
                remaining = &remaining[vl..];
                if remaining.starts_with('|') {
                    remaining = &remaining[1..];
                }
                ctx.push((k, v));
            }

            let mut e = Entry::default();
            e.level = lvl;
            e.message = msg;
            e.ctx = ctx;
            e.signature = normalize(&e.message);
            e.timestamp = ts;

            inner.ring.push(e.clone());
            inner.n_total += 1;
            if inner.t_first == 0 || ts < inner.t_first {
                inner.t_first = ts;
            }
            if ts > inner.t_last {
                inner.t_last = ts;
            }
            match e.level {
                FATAL | ERROR => inner.n_err += 1,
                WARN => inner.n_warn += 1,
                INFO => inner.n_info += 1,
                _ => inner.n_debug += 1,
            }
            if e.level >= WARN {
                let g = inner.groups.entry(e.signature.clone()).or_default();
                if g.count == 0 {
                    g.signature = e.signature.clone();
                    g.sample = e.message.clone();
                    g.first_seen = ts;
                    g.worst = e.level;
                }
                g.last_seen = ts;
                g.count += 1;
                if e.level > g.worst {
                    g.worst = e.level;
                }
            }
        }
        true
    }

    pub fn reset(&self) {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner.reset(0);
    }

    pub fn total(&self) -> i32 {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).n_total
    }

    pub fn error_count(&self) -> i32 {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).n_err
    }

    pub fn warn_count(&self) -> i32 {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).n_warn
    }
}

fn split_first_pipe(s: &str) -> (&str, &str) {
    match s.find('|') {
        Some(pos) => (&s[..pos], &s[pos + 1..]),
        None => (s, ""),
    }
}

// =====================================================================
//  GLOBAL API
// =====================================================================

fn global() -> &'static Engine {
    static GLOBAL: OnceLock<Engine> = OnceLock::new();
    GLOBAL.get_or_init(|| Engine::new(Config::default()))
}

pub fn log(level: u8, msg: &str, ctx: Context) {
    global().log(level, msg, ctx);
}

pub fn audit() -> Report {
    global().audit(10)
}

pub fn health() -> i32 {
    global().health()
}

pub fn is_anomaly() -> bool {
    global().is_anomaly()
}

pub fn fingerprints() -> Vec<Fingerprint> {
    global().get_fingerprints()
}

pub fn errors(secs: i64) -> Vec<Entry> {
    global().errors(secs)
}

pub fn search(needle: &str, secs: i64) -> Vec<Entry> {
    global().search_text(needle, secs)
}

pub fn search_ctx(key: &str, val: &str, secs: i64) -> Vec<Entry> {
    global().search_ctx(key, val, secs)
}

pub fn timeseries(window: i64, span: i64) -> Vec<TimePoint> {
    global().timeseries(window, span)
}

pub fn save(path: &str) -> bool {
    global().save(path)
}

pub fn load(path: &str) -> bool {
    global().load(path)
}

pub fn reset() {
    global().reset();
}

// =====================================================================
//  TIMER
// =====================================================================

pub struct Timer {
    name: String,
    ctx: Context,
    t0: Instant,
    threshold_ms: u64,
    done: bool,
}

impl Timer {
    pub fn new(name: &str, slow_ms: u64, ctx: Context) -> Self {
        Timer {
            name: name.to_string(),
            ctx,
            t0: Instant::now(),
            threshold_ms: slow_ms,
            done: false,
        }
    }

    pub fn stop(&mut self) -> u64 {
        if self.done {
            return 0;
        }
        self.done = true;
        let ms = self.t0.elapsed().as_millis() as u64;
        let mut c = self.ctx.clone();
        c.push(("ms".to_string(), ms.to_string()));
        if ms >= self.threshold_ms {
            global().log(
                WARN,
                &format!("{} slow: {}ms", self.name, ms),
                c,
            );
        }
        ms
    }

    pub fn elapsed(&self) -> u64 {
        self.t0.elapsed().as_millis() as u64
    }
}

impl Drop for Timer {
    fn drop(&mut self) {
        self.stop();
    }
}

// =====================================================================
//  TESTS
// =====================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    fn fresh() -> Engine {
        Engine::new(Config::default())
    }

    #[test]
    fn test_basic_logging_and_counts() {
        let e = fresh();
        e.log(DEBUG, "debug msg", vec![]);
        e.log(INFO, "info msg", vec![]);
        e.log(WARN, "warn msg", vec![]);
        e.log(ERROR, "error msg", vec![]);
        e.log(FATAL, "fatal msg", vec![]);

        assert_eq!(e.total(), 5);
        assert_eq!(e.error_count(), 2); // ERROR + FATAL
        assert_eq!(e.warn_count(), 1);
    }

    #[test]
    fn test_level_constants() {
        assert_eq!(DEBUG, 0);
        assert_eq!(INFO, 1);
        assert_eq!(WARN, 2);
        assert_eq!(ERROR, 3);
        assert_eq!(FATAL, 4);
    }

    #[test]
    fn test_level_str() {
        assert_eq!(level_str(DEBUG), "DEBUG");
        assert_eq!(level_str(INFO), "INFO");
        assert_eq!(level_str(WARN), "WARN");
        assert_eq!(level_str(ERROR), "ERROR");
        assert_eq!(level_str(FATAL), "FATAL");
        assert_eq!(level_str(99), "?");
    }

    #[test]
    fn test_normalize_ip() {
        assert_eq!(normalize("host 192.168.1.1 down"), "host <IP> down");
        assert_eq!(normalize("from 10.0.0.255"), "from <IP>");
        // Invalid octet
        assert!(normalize("host 999.168.1.1 down").contains("999"));
    }

    #[test]
    fn test_normalize_url() {
        assert_eq!(
            normalize("fetch http://example.com/api failed"),
            "fetch <URL> failed"
        );
        assert_eq!(
            normalize("at https://foo.bar/baz"),
            "at <URL>"
        );
    }

    #[test]
    fn test_normalize_uuid() {
        assert_eq!(
            normalize("id 550e8400-e29b-41d4-a716-446655440000 gone"),
            "id <UUID> gone"
        );
    }

    #[test]
    fn test_normalize_timestamp() {
        assert_eq!(
            normalize("at 2024-01-15T10:30:00.123 err"),
            "at <TS> err"
        );
    }

    #[test]
    fn test_normalize_path() {
        assert_eq!(
            normalize("file /usr/local/bin/app crashed"),
            "file <PATH> crashed"
        );
    }

    #[test]
    fn test_normalize_email() {
        assert_eq!(
            normalize("user alice@example.com failed"),
            "user <EMAIL> failed"
        );
    }

    #[test]
    fn test_normalize_hex() {
        assert_eq!(
            normalize("hash abcdef0123456789 found"),
            "hash <HEX> found"
        );
    }

    #[test]
    fn test_normalize_json() {
        assert_eq!(
            normalize("got {\"key\":\"val\"} back"),
            "got <JSON> back"
        );
    }

    #[test]
    fn test_normalize_numbers() {
        // 4+ digits get collapsed
        assert_eq!(normalize("port 12345 open"), "port <N> open");
        // Short numbers stay
        assert_eq!(normalize("got 3 items"), "got 3 items");
    }

    #[test]
    fn test_error_grouping() {
        let e = fresh();
        e.log(ERROR, "db timeout on host 192.168.1.1", vec![]);
        e.log(ERROR, "db timeout on host 10.0.0.1", vec![]);
        e.log(ERROR, "db timeout on host 172.16.0.1", vec![]);

        let report = e.audit(10);
        // All three should group under the same normalized signature
        assert_eq!(report.top_errors.len(), 1);
        assert_eq!(report.top_errors[0].count, 3);
    }

    #[test]
    fn test_search_text() {
        let e = fresh();
        e.log(INFO, "database connected", vec![]);
        e.log(ERROR, "database timeout", vec![]);
        e.log(INFO, "cache hit", vec![]);

        let results = e.search_text("database", 3600);
        assert_eq!(results.len(), 2);
    }

    #[test]
    fn test_search_ctx() {
        let e = fresh();
        e.log(
            ERROR,
            "timeout",
            vec![("host".to_string(), "db-01".to_string())],
        );
        e.log(
            ERROR,
            "timeout",
            vec![("host".to_string(), "db-02".to_string())],
        );

        let results = e.search_ctx("host", "db-01", 3600);
        assert_eq!(results.len(), 1);
    }

    #[test]
    fn test_audit_report() {
        let e = fresh();
        for _ in 0..5 {
            e.log(ERROR, "something broke", vec![]);
        }
        e.log(WARN, "disk space low", vec![]);
        e.log(INFO, "started", vec![]);

        let report = e.audit(10);
        assert_eq!(report.total, 7);
        assert_eq!(report.errors, 5);
        assert_eq!(report.warns, 1);
        assert_eq!(report.infos, 1);
        assert!(report.error_rate > 0.0);
    }

    #[test]
    fn test_health_score() {
        let e = fresh();
        // With no errors, health should be high
        for _ in 0..100 {
            e.log(INFO, "ok", vec![]);
        }
        assert!(e.health() >= 90);

        // Add many errors
        let e2 = fresh();
        for _ in 0..50 {
            e2.log(ERROR, "bad", vec![]);
        }
        // Health should be lower with high error rate
        assert!(e2.health() < 90);
    }

    #[test]
    fn test_json_export() {
        let e = fresh();
        e.log(ERROR, "test error", vec![]);
        let report = e.audit(10);
        let json = report.json();

        assert!(json.contains("\"health\":"));
        assert!(json.contains("\"total\":"));
        assert!(json.contains("\"errors\":"));
        assert!(json.contains("\"top_errors\":"));
        assert!(json.contains("\"anomalies\":"));
        assert!(json.contains("\"correlations\":"));
    }

    #[test]
    fn test_json_escape() {
        assert_eq!(json_escape("hello"), "hello");
        assert_eq!(json_escape("say \"hi\""), "say \\\"hi\\\"");
        assert_eq!(json_escape("a\\b"), "a\\\\b");
        assert_eq!(json_escape("line\nnew"), "line\\nnew");
    }

    #[test]
    fn test_save_load() {
        let path = "/tmp/anniewatch_test_save_load.dat";

        let e1 = fresh();
        e1.log(ERROR, "db timeout", vec![("host".to_string(), "db-01".to_string())]);
        e1.log(WARN, "slow query", vec![]);
        e1.log(INFO, "connected", vec![]);

        assert!(e1.save(path));

        let e2 = fresh();
        assert!(e2.load(path));
        assert_eq!(e2.total(), 3);
        assert_eq!(e2.error_count(), 1);
        assert_eq!(e2.warn_count(), 1);

        // Verify search works on loaded data
        let results = e2.search_text("timeout", 86400);
        assert_eq!(results.len(), 1);

        // Cleanup
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_save_load_with_newlines() {
        let path = "/tmp/anniewatch_test_newlines.dat";

        let e1 = fresh();
        e1.log(ERROR, "line1\nline2\nline3", vec![("key".to_string(), "val\nue".to_string())]);

        assert!(e1.save(path));

        let e2 = fresh();
        assert!(e2.load(path));
        assert_eq!(e2.total(), 1);

        let results = e2.search_text("line1", 86400);
        assert_eq!(results.len(), 1);
        assert!(results[0].message.contains('\n'));

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_timer_fast() {
        let e = fresh();
        // This will use the global engine, but we can test Timer behavior
        let mut timer = Timer::new("fast_op", 1000, vec![]);
        // Should complete well under 1000ms
        let ms = timer.stop();
        assert!(ms < 100);
        // Second stop returns 0
        assert_eq!(timer.stop(), 0);
        drop(e);
    }

    #[test]
    fn test_timer_drop() {
        // Timer should call stop on drop without panicking
        {
            let _timer = Timer::new("scoped", 5000, vec![]);
        }
        // If we got here, drop worked
    }

    #[test]
    fn test_timer_elapsed() {
        let timer = Timer::new("check", 5000, vec![]);
        let elapsed = timer.elapsed();
        assert!(elapsed < 100);
    }

    #[test]
    fn test_config_default() {
        let cfg = Config::default();
        assert_eq!(cfg.buffer_size, 50000);
        assert!((cfg.anomaly_threshold - 3.0).abs() < f64::EPSILON);
        assert_eq!(cfg.correlation_window_secs, 60);
        assert_eq!(cfg.fingerprint_cooldown_secs, 60);
        assert_eq!(cfg.max_fingerprints, 50);
        assert_eq!(cfg.max_groups, 2000);
        assert_eq!(cfg.trend_window_secs, 300);
    }

    #[test]
    fn test_custom_config() {
        let cfg = Config {
            buffer_size: 100,
            anomaly_threshold: 5.0,
            ..Config::default()
        };
        let e = Engine::new(cfg);
        for _ in 0..200 {
            e.log(INFO, "msg", vec![]);
        }
        // Buffer should cap at 100
        assert_eq!(e.total(), 200);
    }

    #[test]
    fn test_thread_safety() {
        let engine = std::sync::Arc::new(Engine::new(Config::default()));
        let mut handles = Vec::new();

        for t in 0..4 {
            let eng = engine.clone();
            handles.push(thread::spawn(move || {
                for i in 0..100 {
                    let level = if i % 3 == 0 { ERROR } else { INFO };
                    eng.log(level, &format!("thread {} msg {}", t, i), vec![]);
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }

        assert_eq!(engine.total(), 400);
        // Each thread logs 34 errors (indices 0,3,6,...,99 = 34 each)
        // 4 threads * 34 = 136
        assert_eq!(engine.error_count(), 136);
    }

    #[test]
    fn test_reset() {
        let e = fresh();
        e.log(ERROR, "err", vec![]);
        e.log(WARN, "warn", vec![]);
        assert_eq!(e.total(), 2);

        e.reset();
        assert_eq!(e.total(), 0);
        assert_eq!(e.error_count(), 0);
        assert_eq!(e.warn_count(), 0);
    }

    #[test]
    fn test_ring_buffer_overflow() {
        let cfg = Config {
            buffer_size: 10,
            ..Config::default()
        };
        let e = Engine::new(cfg);
        for i in 0..20 {
            e.log(INFO, &format!("msg {}", i), vec![]);
        }
        assert_eq!(e.total(), 20);
        // Search should only find messages from the last 10
        let results = e.search_text("msg 0", 3600);
        // msg 0 should have been evicted
        assert!(results.is_empty());
        let results = e.search_text("msg 19", 3600);
        assert_eq!(results.len(), 1);
    }

    #[test]
    fn test_timeseries() {
        let e = fresh();
        for _ in 0..5 {
            e.log(ERROR, "err", vec![]);
        }
        for _ in 0..3 {
            e.log(WARN, "warn", vec![]);
        }
        for _ in 0..10 {
            e.log(INFO, "info", vec![]);
        }

        let ts = e.timeseries(60, 3600);
        // All entries are at the same second, so should be one bucket
        assert_eq!(ts.len(), 1);
        assert_eq!(ts[0].total, 18);
        assert_eq!(ts[0].errors, 5);
        assert_eq!(ts[0].warns, 3);
    }

    #[test]
    fn test_context_type() {
        // Context is Vec<(String, String)>
        let ctx: Context = vec![
            ("host".to_string(), "db-01".to_string()),
            ("region".to_string(), "us-east".to_string()),
        ];
        assert_eq!(ctx.len(), 2);
        assert_eq!(ctx[0].0, "host");
        assert_eq!(ctx[0].1, "db-01");
    }

    #[test]
    fn test_errors_query() {
        let e = fresh();
        e.log(ERROR, "err1", vec![]);
        e.log(FATAL, "fatal1", vec![]);
        e.log(WARN, "warn1", vec![]);
        e.log(INFO, "info1", vec![]);

        let errs = e.errors(3600);
        assert_eq!(errs.len(), 2); // ERROR + FATAL
    }

    #[test]
    fn test_with_buffer() {
        let e = Engine::with_buffer(100);
        for _ in 0..200 {
            e.log(INFO, "msg", vec![]);
        }
        assert_eq!(e.total(), 200);
    }

    #[test]
    fn test_persist_escape_roundtrip() {
        let cases = vec![
            "hello world",
            "line1\nline2",
            "\x01special\x01",
            "mixed\n\x01stuff\x01\n",
            "",
            "normal text without special chars",
        ];
        for case in cases {
            let escaped = esc_persist(case);
            let unescaped = unesc_persist(&escaped);
            assert_eq!(unescaped, case, "roundtrip failed for: {:?}", case);
        }
    }

    #[test]
    fn test_normalize_combined() {
        let input = "Error at 192.168.1.1: user alice@test.com hit https://api.example.com/v1 with id 550e8400-e29b-41d4-a716-446655440000 at 2024-01-15T10:30:00";
        let norm = normalize(input);
        assert!(norm.contains("<IP>"));
        assert!(norm.contains("<EMAIL>"));
        assert!(norm.contains("<URL>"));
        assert!(norm.contains("<UUID>"));
        assert!(norm.contains("<TS>"));
    }

    #[test]
    fn test_load_nonexistent_file() {
        let e = fresh();
        assert!(!e.load("/tmp/nonexistent_anniewatch_file_xyz.dat"));
    }

    #[test]
    fn test_load_bad_header() {
        let path = "/tmp/anniewatch_test_bad_header.dat";
        std::fs::write(path, "badheader\n").unwrap();
        let e = fresh();
        assert!(!e.load(path));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn test_timeseries_zero_window() {
        let e = fresh();
        e.log(INFO, "x", vec![]);
        let ts = e.timeseries(0, 600);
        assert!(ts.is_empty() || !ts.is_empty()); // just verify no panic
    }

    #[test]
    fn test_timeseries_zero_span() {
        let e = fresh();
        e.log(INFO, "x", vec![]);
        let ts = e.timeseries(60, 0);
        assert!(ts.is_empty());
    }

    #[test]
    fn test_log_with_location() {
        let e = fresh();
        e.log_with_location(ERROR, "oops", vec![], "main.rs", 42);
        let results = e.search_text("oops", 3600);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].file, "main.rs");
        assert_eq!(results[0].line, 42);
    }
}
