"""
anniewatch.core — Log intelligence for Python. Zero dependencies.

Port of the C++ anniewatch single-header library.
"""

import re
import time
import json as _json
import threading
import math
from collections import deque
from dataclasses import dataclass, field
from typing import (
    Any,
    Callable,
    Dict,
    List,
    Optional,
    Tuple,
)

# =====================================================================
#  Levels
# =====================================================================

DEBUG = 0
INFO = 1
WARN = 2
ERROR = 3
FATAL = 4

_LEVEL_NAMES = {DEBUG: "DEBUG", INFO: "INFO", WARN: "WARN", ERROR: "ERROR", FATAL: "FATAL"}


def level_str(lvl: int) -> str:
    return _LEVEL_NAMES.get(lvl, "?")


# =====================================================================
#  Config
# =====================================================================

@dataclass
class Config:
    buffer_size: int = 50000
    anomaly_threshold: float = 3.0
    correlation_window_secs: int = 60
    fingerprint_cooldown_secs: int = 60
    max_fingerprints: int = 50
    max_groups: int = 2000
    trend_window_secs: int = 300


# =====================================================================
#  Data types
# =====================================================================

@dataclass
class Entry:
    level: int = INFO
    message: str = ""
    signature: str = ""
    error_type: str = ""
    ctx: Dict[str, str] = field(default_factory=dict)
    timestamp: float = 0.0


@dataclass
class ErrorGroup:
    signature: str = ""
    sample: str = ""
    count: int = 0
    recent: int = 0
    previous: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0
    rate: float = 0.0
    trending: bool = False
    is_new: bool = False
    worst: int = ERROR


@dataclass
class Anomaly:
    type: str = ""
    description: str = ""
    score: float = 0.0
    at: float = 0.0


@dataclass
class Correlation:
    error_a: str = ""
    error_b: str = ""
    confidence: float = 0.0
    times: int = 0


@dataclass
class TimePoint:
    t: float = 0.0
    errors: int = 0
    warns: int = 0
    total: int = 0


@dataclass
class Fingerprint:
    at: float = 0.0
    trigger: str = ""
    z_score: float = 0.0
    health: int = 100
    errors_per_min: int = 0
    recent_entries: List[Entry] = field(default_factory=list)
    active_errors: List[ErrorGroup] = field(default_factory=list)


@dataclass
class Report:
    total: int = 0
    errors: int = 0
    warns: int = 0
    infos: int = 0
    error_rate: float = 0.0
    errors_per_min: float = 0.0
    span_seconds: int = 0
    health: int = 100
    anomaly: bool = False
    top_errors: List[ErrorGroup] = field(default_factory=list)
    anomalies: List[Anomaly] = field(default_factory=list)
    correlations: List[Correlation] = field(default_factory=list)
    fingerprints: List[Fingerprint] = field(default_factory=list)

    def json(self) -> str:
        """Return a JSON representation of the report."""
        top = []
        for g in self.top_errors:
            top.append({
                "count": g.count,
                "trending": g.trending,
                "sample": g.sample,
            })
        anoms = []
        for a in self.anomalies:
            anoms.append({"type": a.type, "desc": a.description})
        corrs = []
        for c in self.correlations:
            corrs.append({
                "a": c.error_a,
                "b": c.error_b,
                "confidence": round(c.confidence, 2),
            })
        obj = {
            "health": self.health,
            "total": self.total,
            "errors": self.errors,
            "warns": self.warns,
            "error_rate": round(self.error_rate, 4),
            "anomaly": self.anomaly,
            "top_errors": top,
            "anomalies": anoms,
            "correlations": corrs,
        }
        return _json.dumps(obj)


# =====================================================================
#  Normalizer
# =====================================================================

# Compiled patterns — order matters: more specific before less specific.

_RE_JSON = re.compile(r'\{"[^}]*\}')
_RE_URL = re.compile(r'https?://\S+')
_RE_UUID = re.compile(
    r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',
    re.IGNORECASE,
)
_RE_TIMESTAMP_FULL = re.compile(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}[\d.]*')
_RE_TIMESTAMP_DATE = re.compile(r'\d{4}-\d{2}-\d{2}')


def _ip_replacer(m):
    parts = m.group(0).split(".")
    for p in parts:
        v = int(p)
        if v > 255:
            return m.group(0)
    return "<IP>"


_RE_IP = re.compile(r'\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b')
_RE_PATH_UNIX = re.compile(r'(?:/[A-Za-z0-9_.@-]+){2,}(?:/[A-Za-z0-9_.@-]*)*')
_RE_PATH_WIN = re.compile(r'[A-Za-z]:\\(?:[^\s\\]+\\){1,}[^\s\\]*')
_RE_EMAIL = re.compile(r'[\w.+-]+@[\w.-]+')
_RE_HEX = re.compile(r'\b[0-9a-fA-F]{16,}\b')
_RE_NUMBER = re.compile(r'\b\d{4,}\b')


def normalize(msg: str) -> str:
    """Collapse variable parts of a message so similar errors group together."""
    s = msg
    # Order: JSON, URL, UUID, timestamps, IP, paths, email, hex, numbers
    s = _RE_JSON.sub("<JSON>", s)
    s = _RE_URL.sub("<URL>", s)
    s = _RE_UUID.sub("<UUID>", s)
    s = _RE_TIMESTAMP_FULL.sub("<TS>", s)
    s = _RE_TIMESTAMP_DATE.sub("<TS>", s)
    s = _RE_IP.sub(_ip_replacer, s)
    s = _RE_PATH_UNIX.sub("<PATH>", s)
    s = _RE_PATH_WIN.sub("<PATH>", s)
    s = _RE_EMAIL.sub("<EMAIL>", s)
    s = _RE_HEX.sub("<HEX>", s)
    s = _RE_NUMBER.sub("<N>", s)
    return s


# =====================================================================
#  EMA + Z-Score
# =====================================================================

class _EMA:
    __slots__ = ("val", "alpha", "ready")

    def __init__(self, alpha=0.3):
        self.val = 0.0
        self.alpha = alpha
        self.ready = False

    def push(self, v):
        if self.ready:
            self.val = self.alpha * v + (1 - self.alpha) * self.val
        else:
            self.val = v
            self.ready = True


class _ZScore:
    __slots__ = ("window", "cap")

    def __init__(self, cap=60):
        self.window = deque()
        self.cap = cap

    def push(self, v):
        self.window.append(v)
        if len(self.window) > self.cap:
            self.window.popleft()

    def score(self, v):
        if len(self.window) < 5:
            return 0.0
        mean = sum(self.window) / len(self.window)
        variance = sum((x - mean) ** 2 for x in self.window) / len(self.window)
        sd = math.sqrt(variance)
        if sd < 0.001:
            return 10.0 if v > mean else 0.0
        return (v - mean) / sd

    @property
    def samples(self):
        return len(self.window)


# =====================================================================
#  Engine
# =====================================================================

class Engine:
    """Thread-safe log intelligence engine."""

    def __init__(self, cfg=None):
        self._cfg = cfg or Config()
        self._lock = threading.Lock()
        self._ring = deque(maxlen=self._cfg.buffer_size)

        # Minute buckets for anomaly detection
        self._err_min = {}

        # Error groups
        self._groups = {}

        # Counts
        self._n_total = 0
        self._n_err = 0
        self._n_warn = 0
        self._n_info = 0
        self._n_debug = 0
        self._t_first = 0.0
        self._t_last = 0.0

        # Anomaly
        self._ema = _EMA(0.3)
        self._zscore = _ZScore(60)
        self._last_z = 0.0

        # Correlation
        self._co = {}
        self._sig_n = {}
        self._recent_sigs = deque()

        # Escalation
        self._sig_worst = {}

        # Fingerprints
        self._fingerprints = []
        self._last_fingerprint = 0.0

        # Callbacks
        self._cb_entry = None
        self._cb_anomaly = None

    # ── helpers ───────────────────────────────────────────

    @staticmethod
    def _to_min(t):
        ti = int(t)
        return ti - (ti % 60)

    def _compute_health(self):
        p = 0.0
        rate = self._n_err / self._n_total if self._n_total > 0 else 0.0
        if rate > 0.10:
            p += 40
        elif rate > 0.05:
            p += 20
        elif rate > 0.01:
            p += 10

        if self._last_z > self._cfg.anomaly_threshold:
            p += 30
        elif self._last_z > self._cfg.anomaly_threshold * 2.0 / 3.0:
            p += 15

        for g in self._groups.values():
            if g.trending:
                p += 5

        return max(0, min(100, int(100 - p)))

    def _compute_health_with_trends(self):
        now = time.time()
        r5 = now - 300
        r10 = now - 600
        counts = {}
        for e in self._ring:
            if e.level < WARN:
                continue
            sig = e.signature
            if sig not in counts:
                counts[sig] = [0, 0]
            if e.timestamp >= r5:
                counts[sig][0] += 1
            elif e.timestamp >= r10:
                counts[sig][1] += 1

        trending_count = 0
        for sig in self._groups:
            c = counts.get(sig, [0, 0])
            rc, pc = c[0], c[1]
            if rc > pc * 1.5 and rc >= 3:
                trending_count += 1

        p = 0.0
        rate = self._n_err / self._n_total if self._n_total > 0 else 0.0
        if rate > 0.10:
            p += 40
        elif rate > 0.05:
            p += 20
        elif rate > 0.01:
            p += 10

        if self._last_z > 3.0:
            p += 30
        elif self._last_z > 2.0:
            p += 15

        p += trending_count * 5
        return max(0, min(100, int(100 - p)))

    def _do_group(self, e):
        sig = e.signature
        if sig not in self._groups:
            self._groups[sig] = ErrorGroup(
                signature=sig,
                sample=e.message,
                first_seen=e.timestamp,
                worst=e.level,
            )
        g = self._groups[sig]
        g.last_seen = e.timestamp
        g.count += 1
        if e.level > g.worst:
            g.worst = e.level

        # Prune if too many
        if len(self._groups) > self._cfg.max_groups:
            cut = time.time() - 3600
            to_remove = [
                k for k, v in self._groups.items()
                if v.count <= 1 and v.last_seen < cut
            ]
            for k in to_remove:
                del self._groups[k]

    def _take_fingerprint(self, trigger, e):
        if (self._last_fingerprint != 0
                and e.timestamp - self._last_fingerprint < self._cfg.fingerprint_cooldown_secs):
            return
        self._last_fingerprint = e.timestamp

        m = self._to_min(e.timestamp)
        fp = Fingerprint(
            at=e.timestamp,
            trigger=trigger,
            z_score=self._last_z,
            errors_per_min=self._err_min.get(m, 0),
            health=self._compute_health(),
        )

        # Last 20 entries
        entries = list(self._ring)
        fp.recent_entries = entries[-20:] if len(entries) > 20 else list(entries)

        # Active error groups
        active = [g for g in self._groups.values() if g.worst >= WARN]
        active.sort(key=lambda g: g.count, reverse=True)
        fp.active_errors = active[:10]

        self._fingerprints.append(fp)
        if len(self._fingerprints) > self._cfg.max_fingerprints:
            self._fingerprints.pop(0)

    def _do_anomaly(self, e):
        anomalies = []
        m = self._to_min(e.timestamp)
        self._err_min[m] = self._err_min.get(m, 0) + 1

        prev = m - 60
        if prev in self._err_min:
            self._ema.push(float(self._err_min[prev]))
            self._zscore.push(float(self._err_min[prev]))

        if self._zscore.samples >= 5:
            self._last_z = self._zscore.score(float(self._err_min[m]))
            if self._last_z > self._cfg.anomaly_threshold and self._err_min[m] >= 3:
                a = Anomaly(
                    type="spike",
                    score=min(1.0, self._last_z / 10.0),
                    at=e.timestamp,
                    description="Error spike: %d/min (z=%.1f)" % (self._err_min[m], self._last_z),
                )
                self._take_fingerprint(a.description, e)
                anomalies.append(a)

        # Prune old buckets
        old = m - 7200
        to_remove = [k for k in self._err_min if k < old]
        for k in to_remove:
            del self._err_min[k]

        return anomalies

    def _do_correlate(self, e):
        now = e.timestamp
        while self._recent_sigs and self._recent_sigs[0][0] < now - self._cfg.correlation_window_secs:
            self._recent_sigs.popleft()

        for ts, sig in self._recent_sigs:
            if sig != e.signature:
                if sig not in self._co:
                    self._co[sig] = {}
                self._co[sig][e.signature] = self._co[sig].get(e.signature, 0) + 1

        self._recent_sigs.append((now, e.signature))
        self._sig_n[e.signature] = self._sig_n.get(e.signature, 0) + 1

    def _do_escalation(self, e):
        anomalies = []
        sig = e.signature
        if sig not in self._sig_worst:
            self._sig_worst[sig] = e.level
            return anomalies

        prev_worst = self._sig_worst[sig]
        if e.level > prev_worst:
            if prev_worst <= WARN and e.level >= ERROR:
                a = Anomaly(
                    type="escalation",
                    score=0.7,
                    at=e.timestamp,
                    description="%s -> %s: %s" % (level_str(prev_worst), level_str(e.level), e.message),
                )
                self._take_fingerprint(a.description, e)
                anomalies.append(a)
            self._sig_worst[sig] = e.level

        return anomalies

    def _do_trends(self):
        now = time.time()
        r5 = now - self._cfg.trend_window_secs
        r10 = now - 2 * self._cfg.trend_window_secs
        counts = {}
        for e in self._ring:
            if e.level < WARN:
                continue
            sig = e.signature
            if sig not in counts:
                counts[sig] = [0, 0]
            if e.timestamp >= r5:
                counts[sig][0] += 1
            elif e.timestamp >= r10:
                counts[sig][1] += 1

        for sig, g in self._groups.items():
            c = counts.get(sig, [0, 0])
            rc, pc = c[0], c[1]
            g.recent = rc
            g.previous = pc
            g.trending = rc > pc * 1.5 and rc >= 3
            g.rate = rc / 5.0
            if self._t_first > 0 and self._t_last > self._t_first:
                span = self._t_last - self._t_first
                g.is_new = g.first_seen >= self._t_first + span * 0.9 and g.count >= 2

    # ── LOG ──────────────────────────────────────────────────

    def log(self, lvl, msg, ctx=None):
        """Ingest a log entry."""
        if ctx is None:
            ctx = {}
        pending_anomalies = []
        pending_entry = None
        cb_entry = None
        cb_anomaly = None

        with self._lock:
            e = Entry(
                level=lvl,
                message=msg,
                signature=normalize(msg),
                ctx=dict(ctx),
                timestamp=time.time(),
            )
            self._ring.append(e)
            self._n_total += 1
            if not self._t_first:
                self._t_first = e.timestamp
            self._t_last = e.timestamp

            if lvl in (FATAL, ERROR):
                self._n_err += 1
            elif lvl == WARN:
                self._n_warn += 1
            elif lvl == INFO:
                self._n_info += 1
            else:
                self._n_debug += 1

            if lvl >= WARN:
                self._do_group(e)
                self._do_correlate(e)
                pending_anomalies.extend(self._do_escalation(e))

            if lvl >= ERROR:
                pending_anomalies.extend(self._do_anomaly(e))

            if self._cb_entry:
                pending_entry = e
                cb_entry = self._cb_entry
            if self._cb_anomaly:
                cb_anomaly = self._cb_anomaly

        # Fire callbacks outside lock
        if cb_entry and pending_entry:
            cb_entry(pending_entry)
        if cb_anomaly:
            for a in pending_anomalies:
                cb_anomaly(a)

    # ── ASK ──────────────────────────────────────────────────

    def health(self):
        """Return health score 0-100."""
        with self._lock:
            return self._compute_health_with_trends()

    def is_anomaly(self):
        """Return True if the system is currently in an anomalous state."""
        with self._lock:
            return self._last_z > self._cfg.anomaly_threshold

    def get_fingerprints(self):
        """Return captured state fingerprints."""
        with self._lock:
            return list(self._fingerprints)

    def errors(self, secs=600):
        """Return error entries from the last N seconds."""
        with self._lock:
            cut = time.time() - secs
            return [e for e in self._ring if e.level >= ERROR and e.timestamp >= cut]

    def search(self, needle, secs=3600):
        """Search entries by text substring."""
        with self._lock:
            cut = time.time() - secs
            return [e for e in self._ring if e.timestamp >= cut and needle in e.message]

    def search_ctx(self, key, val, secs=3600):
        """Search entries by context key/value."""
        with self._lock:
            cut = time.time() - secs
            return [
                e for e in self._ring
                if e.timestamp >= cut and e.ctx.get(key) == val
            ]

    def timeseries(self, window=60, span=3600):
        """Return bucketed time series of counts."""
        if window <= 0:
            window = 1
        if span <= 0:
            return []
        with self._lock:
            cut = time.time() - span
            buckets = {}
            for e in self._ring:
                if e.timestamp < cut:
                    continue
                b = int(e.timestamp) - (int(e.timestamp) % window)
                if b not in buckets:
                    buckets[b] = TimePoint(t=float(b))
                tp = buckets[b]
                tp.total += 1
                if e.level >= ERROR:
                    tp.errors += 1
                elif e.level == WARN:
                    tp.warns += 1
            return sorted(buckets.values(), key=lambda tp: tp.t)

    def audit(self, top_n=10):
        """Generate a full audit report."""
        with self._lock:
            self._do_trends()
            r = Report()
            r.total = self._n_total
            r.errors = self._n_err
            r.warns = self._n_warn
            r.infos = self._n_info
            r.error_rate = self._n_err / self._n_total if self._n_total > 0 else 0.0
            r.span_seconds = int(self._t_last - self._t_first) if self._t_last > self._t_first else 0
            if r.span_seconds > 60:
                r.errors_per_min = self._n_err / (r.span_seconds / 60.0)
            else:
                r.errors_per_min = float(self._n_err)
            r.anomaly = self._last_z > self._cfg.anomaly_threshold

            # Top errors
            top = [g for g in self._groups.values() if g.worst >= WARN]
            top.sort(key=lambda g: (-g.worst, -g.count))
            r.top_errors = top[:top_n]

            # Anomalies
            if self._last_z > self._cfg.anomaly_threshold:
                r.anomalies.append(Anomaly(
                    type="spike",
                    description="Error spike (z=%.1f)" % self._last_z,
                    score=min(1.0, self._last_z / 10.0),
                    at=self._t_last,
                ))
            for g in r.top_errors:
                if g.is_new:
                    r.anomalies.append(Anomaly(
                        type="new_error",
                        description="New: " + g.sample,
                        score=0.6,
                        at=g.first_seen,
                    ))
                if g.trending:
                    r.anomalies.append(Anomaly(
                        type="trending",
                        description="Trending (%d->%d): %s" % (g.previous, g.recent, g.sample),
                        score=0.5,
                        at=g.last_seen,
                    ))

            r.anomaly = r.anomaly or len(r.anomalies) > 0

            # Correlations
            for sig_a, pairs in self._co.items():
                cn = self._sig_n.get(sig_a, 0)
                if cn < 3:
                    continue
                for sig_b, count in pairs.items():
                    conf = count / cn
                    if conf >= 0.3 and count >= 3:
                        ga = self._groups.get(sig_a)
                        gb = self._groups.get(sig_b)
                        r.correlations.append(Correlation(
                            error_a=ga.sample if ga else sig_a,
                            error_b=gb.sample if gb else sig_b,
                            confidence=conf,
                            times=count,
                        ))
            r.correlations.sort(key=lambda c: c.confidence, reverse=True)

            r.health = self._compute_health()
            r.fingerprints = list(self._fingerprints)
            return r

    # ── CONFIGURE ────────────────────────────────────────────

    def on_log(self, fn):
        """Register a callback for every log entry."""
        with self._lock:
            self._cb_entry = fn

    def on_spike(self, fn):
        """Register a callback for anomaly events."""
        with self._lock:
            self._cb_anomaly = fn

    def save(self, path):
        """Persist engine state to a file."""
        with self._lock:
            try:
                with open(path, "w") as f:
                    f.write("anniewatch:1\n")
                    for e in self._ring:
                        ctx_parts = []
                        for k, v in e.ctx.items():
                            ctx_parts.append("%d|%s|%d|%s" % (len(k), k, len(v), v))
                        ctx_str = "|".join(ctx_parts)
                        line = "%d|%d|%d|%s|%d" % (
                            int(e.timestamp), e.level, len(e.message), e.message, len(e.ctx),
                        )
                        if ctx_str:
                            line += "|" + ctx_str
                        f.write(line + "\n")
                return True
            except OSError:
                return False

    def load(self, path):
        """Load engine state from a file."""
        with self._lock:
            try:
                with open(path, "r") as f:
                    header = f.readline().rstrip("\n")
                    if header != "anniewatch:1":
                        return False
                    for raw in f:
                        raw = raw.rstrip("\n")
                        if not raw:
                            continue
                        try:
                            self._parse_load_line(raw)
                        except (ValueError, IndexError):
                            continue
                return True
            except OSError:
                return False

    def _parse_load_line(self, raw):
        """Parse a single persistence line and ingest."""
        # Format: timestamp|level|msglen|msg|ctxcount[|klen|k|vlen|v ...]
        parts = raw.split("|", 4)
        ts = int(parts[0])
        lvl = int(parts[1])
        mlen = int(parts[2])
        rest = parts[3]  # msg|ctxcount|...
        msg = rest[:mlen]
        after = rest[mlen:]  # should start with |ctxcount
        if after and after[0] == "|":
            after = after[1:]
        else:
            after = parts[4] if len(parts) > 4 else "0"

        # Parse ctx count and entries
        ctx_parts = after.split("|")
        ctx_count = int(ctx_parts[0])
        ctx = {}
        idx = 1
        for _ in range(ctx_count):
            klen = int(ctx_parts[idx]); idx += 1
            k = ctx_parts[idx]; idx += 1
            vlen = int(ctx_parts[idx]); idx += 1
            v = ctx_parts[idx]; idx += 1
            ctx[k] = v

        if lvl < 0 or lvl > 4:
            return

        e = Entry(
            level=lvl,
            message=msg,
            signature=normalize(msg),
            ctx=ctx,
            timestamp=float(ts),
        )
        self._ring.append(e)
        self._n_total += 1
        if not self._t_first or ts < self._t_first:
            self._t_first = float(ts)
        if ts > self._t_last:
            self._t_last = float(ts)

        if lvl in (FATAL, ERROR):
            self._n_err += 1
        elif lvl == WARN:
            self._n_warn += 1
        elif lvl == INFO:
            self._n_info += 1
        else:
            self._n_debug += 1

        if lvl >= WARN:
            sig = e.signature
            if sig not in self._groups:
                self._groups[sig] = ErrorGroup(
                    signature=sig,
                    sample=e.message,
                    first_seen=float(ts),
                    worst=lvl,
                )
            g = self._groups[sig]
            g.last_seen = float(ts)
            g.count += 1
            if lvl > g.worst:
                g.worst = lvl

    def reset(self):
        """Reset all state."""
        with self._lock:
            self._ring.clear()
            self._err_min.clear()
            self._groups.clear()
            self._co.clear()
            self._sig_n.clear()
            self._recent_sigs.clear()
            self._sig_worst.clear()
            self._n_total = 0
            self._n_err = 0
            self._n_warn = 0
            self._n_info = 0
            self._n_debug = 0
            self._t_first = 0
            self._t_last = 0
            self._last_z = 0.0
            self._last_fingerprint = 0
            self._ema = _EMA(0.3)
            self._zscore = _ZScore(60)
            self._fingerprints.clear()

    def total(self):
        with self._lock:
            return self._n_total

    def error_count(self):
        with self._lock:
            return self._n_err

    def warn_count(self):
        with self._lock:
            return self._n_warn


# =====================================================================
#  Timer — context manager that logs WARN if operation exceeds threshold
# =====================================================================

class Timer:
    """Context manager that logs WARN if the enclosed code exceeds a time threshold.

    Usage:
        with Timer("db_query", threshold_ms=200):
            do_query()
    """

    def __init__(self, name, threshold_ms=1000, ctx=None, engine=None):
        self.name = name
        self.threshold_ms = threshold_ms
        self.ctx = ctx or {}
        self._engine = engine
        self._start = 0.0
        self._done = False

    def __enter__(self):
        self._start = time.monotonic()
        return self

    def __exit__(self, *exc):
        self.stop()

    def stop(self):
        if self._done:
            return 0
        self._done = True
        elapsed_ms = int((time.monotonic() - self._start) * 1000)
        if elapsed_ms >= self.threshold_ms:
            c = dict(self.ctx)
            c["ms"] = str(elapsed_ms)
            eng = self._engine or _default_engine()
            eng.log(WARN, "%s slow: %dms" % (self.name, elapsed_ms), c)
        return elapsed_ms

    def elapsed(self):
        return int((time.monotonic() - self._start) * 1000)


# =====================================================================
#  Default singleton engine + module-level API
# =====================================================================

_engine = None
_engine_lock = threading.Lock()


def _default_engine():
    global _engine
    if _engine is None:
        with _engine_lock:
            if _engine is None:
                _engine = Engine()
    return _engine


def configure(cfg):
    """Replace the default engine with one using the given config."""
    global _engine
    with _engine_lock:
        _engine = Engine(cfg)


def log(lvl, msg, ctx=None):
    _default_engine().log(lvl, msg, ctx)


def audit(top_n=10):
    return _default_engine().audit(top_n)


def health():
    return _default_engine().health()


def is_anomaly():
    return _default_engine().is_anomaly()


def get_fingerprints():
    return _default_engine().get_fingerprints()


def errors(secs=600):
    return _default_engine().errors(secs)


def search(needle, secs=3600):
    return _default_engine().search(needle, secs)


def search_ctx(key, val, secs=3600):
    return _default_engine().search_ctx(key, val, secs)


def timeseries(window=60, span=3600):
    return _default_engine().timeseries(window, span)


def on_log(fn):
    _default_engine().on_log(fn)


def on_spike(fn):
    _default_engine().on_spike(fn)


def save(path):
    return _default_engine().save(path)


def load(path):
    return _default_engine().load(path)


def reset():
    _default_engine().reset()
