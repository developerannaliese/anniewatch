/*
 * anniewatch — Log intelligence for JavaScript/TypeScript
 * Version 1.1.0
 *
 * Zero dependencies. Import and go.
 *
 * LOG:
 *   aw.log(aw.ERROR, "db timeout");
 *   aw.log(aw.ERROR, "db timeout", { host: "db-01" });
 *
 * ASK:
 *   aw.audit()        -> full report
 *   aw.health()       -> 0-100 score
 *   aw.isAnomaly()    -> boolean
 *   aw.errors(600)    -> errors in last 10min
 *   aw.search("db")   -> find matching entries
 *
 * CONFIGURE:
 *   aw.onSpike(cb)    -> alert on anomalies
 *   aw.save()         -> returns serialized state
 *   aw.load(data)     -> restores state
 *
 * MIT License — github.com/developerannaliese/anniewatch-js
 */

// =====================================================================
//  PUBLIC TYPES
// =====================================================================

export const DEBUG = 0;
export const INFO = 1;
export const WARN = 2;
export const ERROR = 3;
export const FATAL = 4;
export type Level = 0 | 1 | 2 | 3 | 4;

export type Context = Record<string, string>;

export interface Config {
  bufferSize: number;
  anomalyThreshold: number;
  correlationWindowSecs: number;
  fingerprintCooldownSecs: number;
  maxFingerprints: number;
  maxGroups: number;
  trendWindowSecs: number;
}

export interface Entry {
  level: Level;
  message: string;
  signature: string;
  errorType: string;
  ctx: Context;
  timestamp: number;
}

export interface ErrorGroup {
  signature: string;
  sample: string;
  count: number;
  recent: number;
  previous: number;
  firstSeen: number;
  lastSeen: number;
  rate: number;
  trending: boolean;
  isNew: boolean;
  worst: Level;
}

export interface Anomaly {
  type: string;
  description: string;
  score: number;
  at: number;
}

export interface Correlation {
  errorA: string;
  errorB: string;
  confidence: number;
  times: number;
}

export interface TimePoint {
  t: number;
  errors: number;
  warns: number;
  total: number;
}

export interface Fingerprint {
  at: number;
  trigger: string;
  zScore: number;
  health: number;
  errorsPerMin: number;
  recentEntries: Entry[];
  activeErrors: ErrorGroup[];
}

export interface Report {
  total: number;
  errors: number;
  warns: number;
  infos: number;
  errorRate: number;
  errorsPerMin: number;
  spanSeconds: number;
  health: number;
  anomaly: boolean;
  topErrors: ErrorGroup[];
  anomalies: Anomaly[];
  correlations: Correlation[];
  fingerprints: Fingerprint[];
  json(): string;
}

// =====================================================================
//  HELPERS
// =====================================================================

const LEVEL_STR: Record<number, string> = {
  0: "DEBUG",
  1: "INFO",
  2: "WARN",
  3: "ERROR",
  4: "FATAL",
};

export function levelStr(l: Level): string {
  return LEVEL_STR[l] ?? "?";
}

function defaultConfig(): Config {
  return {
    bufferSize: 50000,
    anomalyThreshold: 3.0,
    correlationWindowSecs: 60,
    fingerprintCooldownSecs: 60,
    maxFingerprints: 50,
    maxGroups: 2000,
    trendWindowSecs: 300,
  };
}

function nowSecs(): number {
  return Math.floor(Date.now() / 1000);
}

function nowMs(): number {
  if (typeof performance !== "undefined" && typeof performance.now === "function") {
    return performance.now();
  }
  return Date.now();
}

// =====================================================================
//  NORMALIZER
// =====================================================================

function isHex(c: string): boolean {
  return (
    (c >= "0" && c <= "9") ||
    (c >= "a" && c <= "f") ||
    (c >= "A" && c <= "F")
  );
}

function normalize(m: string): string {
  let o = "";
  let i = 0;
  const n = m.length;

  while (i < n) {
    // JSON blobs
    if (m[i] === "{" && i + 1 < n && m[i + 1] === '"') {
      let d = 0;
      while (i < n) {
        if (m[i] === "{") d++;
        else if (m[i] === "}") {
          d--;
          if (!d) { i++; break; }
        }
        i++;
      }
      o += "<JSON>";
      continue;
    }
    // URLs
    if (
      i + 8 < n &&
      (m.substring(i, i + 7) === "http://" || m.substring(i, i + 8) === "https://")
    ) {
      o += "<URL>";
      while (i < n && m[i] !== " " && m[i] !== '"' && m[i] !== "'") i++;
      continue;
    }
    // File paths
    if (
      (m[i] === "/" && i + 1 < n && /[a-zA-Z]/.test(m[i + 1])) ||
      (i + 2 < n && /[a-zA-Z]/.test(m[i]) && m[i + 1] === ":" && m[i + 2] === "\\")
    ) {
      const s = i;
      while (i < n && m[i] !== " " && m[i] !== '"' && m[i] !== "'" && m[i] !== ")") i++;
      let seps = 0;
      for (let j = s; j < i; j++) if (m[j] === "/" || m[j] === "\\") seps++;
      o += seps >= 2 ? "<PATH>" : m.substring(s, i);
      continue;
    }
    // Digits: UUIDs, timestamps, IPs, numbers
    if (m[i] >= "0" && m[i] <= "9") {
      // UUID
      if (i + 35 < n) {
        let ok = true;
        let c = i;
        const segments = [8, 4, 4, 4, 12];
        for (let si = 0; si < segments.length; si++) {
          const seg = segments[si];
          for (let j = 0; j < seg && c < n; j++, c++) {
            if (!isHex(m[c])) { ok = false; break; }
          }
          if (!ok) break;
          if (seg !== 12 && c < n) {
            if (m[c] !== "-") { ok = false; break; }
            c++;
          }
        }
        if (ok && c - i >= 36) { o += "<UUID>"; i = c; continue; }
      }
      // Timestamp
      if (i + 18 < n && m[i + 4] === "-" && m[i + 7] === "-") {
        o += "<TS>";
        i += 10;
        if (i < n && (m[i] === "T" || m[i] === " ")) {
          i++;
          while (i < n && ((m[i] >= "0" && m[i] <= "9") || m[i] === ":" || m[i] === ".")) i++;
        }
        continue;
      }
      // IP address
      {
        let si = i;
        let dots = 0;
        let segs = 0;
        let ok = true;
        for (let s = 0; s < 4 && si < n; s++) {
          const ns = si;
          while (si < n && m[si] >= "0" && m[si] <= "9") si++;
          if (si - ns === 0 || si - ns > 3) { ok = false; break; }
          let octet = 0;
          for (let j = ns; j < si; j++) octet = octet * 10 + (m.charCodeAt(j) - 48);
          if (octet > 255) { ok = false; break; }
          segs++;
          if (s < 3) {
            if (si < n && m[si] === ".") { dots++; si++; }
            else { ok = false; break; }
          }
        }
        if (ok && dots === 3 && segs === 4) { o += "<IP>"; i = si; continue; }
      }
      // Number (4+ digits)
      {
        const s = i;
        while (i < n && m[i] >= "0" && m[i] <= "9") i++;
        o += i - s >= 4 ? "<N>" : m.substring(s, i);
        continue;
      }
    }
    // Hex strings (16+ chars, starting with a-f/A-F)
    if (isHex(m[i]) && !(m[i] >= "0" && m[i] <= "9") && i + 15 < n) {
      const s = i;
      while (i < n && isHex(m[i])) i++;
      o += i - s >= 16 ? "<HEX>" : m.substring(s, i);
      continue;
    }
    // Email
    if (/[a-zA-Z]/.test(m[i])) {
      const s = i;
      while (i < n && (/[a-zA-Z0-9]/.test(m[i]) || m[i] === "." || m[i] === "_" || m[i] === "-" || m[i] === "+")) i++;
      if (i < n && m[i] === "@") {
        i++;
        while (i < n && (/[a-zA-Z0-9]/.test(m[i]) || m[i] === "." || m[i] === "-")) i++;
        o += "<EMAIL>";
        continue;
      }
      o += m.substring(s, i);
      continue;
    }
    o += m[i++];
  }
  return o;
}

// =====================================================================
//  RING BUFFER
// =====================================================================

class Ring<T extends { timestamp: number }> {
  private buf: T[];
  private head = 0;
  private cnt = 0;
  private cap: number;

  constructor(capacity: number) {
    this.cap = Math.max(capacity, 1);
    this.buf = new Array(this.cap);
  }

  push(v: T): void {
    this.buf[this.head] = v;
    this.head = (this.head + 1) % this.cap;
    if (this.cnt < this.cap) this.cnt++;
  }

  count(): number { return this.cnt; }
  capacity(): number { return this.cap; }

  each(fn: (item: T) => void): void {
    const s = this.cnt < this.cap ? 0 : this.head;
    for (let i = 0; i < this.cnt; i++) fn(this.buf[(s + i) % this.cap]);
  }

  since(t: number, fn: (item: T) => void): void {
    if (this.cnt === 0) return;
    const s = this.cnt < this.cap ? 0 : this.head;
    let lo = 0, hi = this.cnt;
    while (lo < hi) {
      const mid = lo + ((hi - lo) >> 1);
      if (this.buf[(s + mid) % this.cap].timestamp < t) lo = mid + 1;
      else hi = mid;
    }
    for (let i = lo; i < this.cnt; i++) fn(this.buf[(s + i) % this.cap]);
  }
}

// =====================================================================
//  EMA
// =====================================================================

class EMA {
  val = 0;
  private alpha: number;
  private ready = false;
  constructor(alpha = 0.3) { this.alpha = alpha; }
  push(v: number): void {
    this.val = this.ready ? this.alpha * v + (1 - this.alpha) * this.val : v;
    this.ready = true;
  }
}

// =====================================================================
//  Z-SCORE
// =====================================================================

class ZScore {
  private w: number[] = [];
  private cap: number;
  constructor(cap = 60) { this.cap = cap; }
  push(v: number): void {
    this.w.push(v);
    if (this.w.length > this.cap) this.w.shift();
  }
  score(v: number): number {
    if (this.w.length < 5) return 0;
    let sum = 0;
    for (const x of this.w) sum += x;
    const mean = sum / this.w.length;
    let variance = 0;
    for (const x of this.w) variance += (x - mean) * (x - mean);
    const sd = Math.sqrt(variance / this.w.length);
    return sd < 0.001 ? (v > mean ? 10.0 : 0) : (v - mean) / sd;
  }
  samples(): number { return this.w.length; }
}

// =====================================================================
//  JSON HELPERS
// =====================================================================

function jsonEscape(s: string): string {
  let o = "";
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    switch (c) {
      case '"': o += '\\"'; break;
      case "\\": o += "\\\\"; break;
      case "\n": o += "\\n"; break;
      case "\r": o += "\\r"; break;
      case "\t": o += "\\t"; break;
      default:
        if (c.charCodeAt(0) < 0x20) {
          o += "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0");
        } else { o += c; }
    }
  }
  return o;
}

// =====================================================================
//  PERSISTENCE HELPERS
// =====================================================================

function escPersist(s: string): string {
  let o = "";
  for (let i = 0; i < s.length; i++) {
    if (s[i] === "\x01") o += "\x01\x01";
    else if (s[i] === "\n") o += "\x01n";
    else o += s[i];
  }
  return o;
}

function unescPersist(s: string): string {
  let o = "";
  for (let i = 0; i < s.length; i++) {
    if (s[i] === "\x01" && i + 1 < s.length) {
      i++;
      if (s[i] === "\x01") o += "\x01";
      else if (s[i] === "n") o += "\n";
      else { o += "\x01"; o += s[i]; }
    } else { o += s[i]; }
  }
  return o;
}

// =====================================================================
//  ENGINE
// =====================================================================

export class Engine {
  private cfg: Config;
  private ring: Ring<Entry>;

  private errMin: Map<number, number> = new Map();
  private groups: Map<string, ErrorGroup> = new Map();

  private nTotal = 0;
  private nErr = 0;
  private nWarn = 0;
  private nInfo = 0;
  private nDebug = 0;
  private tFirst = 0;
  private tLast = 0;

  private ema = new EMA(0.3);
  private zscore = new ZScore(60);
  private lastZ = 0;

  private co: Map<string, Map<string, number>> = new Map();
  private sigN: Map<string, number> = new Map();
  private recentSigs: Array<{ t: number; sig: string }> = [];

  private sigWorst: Map<string, Level> = new Map();

  private _fingerprints: Fingerprint[] = [];
  private lastFingerprint = 0;

  private cbEntry: ((e: Entry) => void) | null = null;
  private cbAnomaly: ((a: Anomaly) => void) | null = null;

  constructor(config?: Partial<Config>) {
    this.cfg = { ...defaultConfig(), ...config };
    this.ring = new Ring<Entry>(this.cfg.bufferSize);
  }

  private toMin(t: number): number { return t - (t % 60); }

  private computeHealth(): number {
    let p = 0;
    const rate = this.nTotal > 0 ? this.nErr / this.nTotal : 0;
    if (rate > 0.10) p += 40;
    else if (rate > 0.05) p += 20;
    else if (rate > 0.01) p += 10;

    if (this.lastZ > this.cfg.anomalyThreshold) p += 30;
    else if (this.lastZ > (this.cfg.anomalyThreshold * 2) / 3) p += 15;

    for (const g of this.groups.values()) {
      if (g.trending) p += 5;
    }
    return Math.max(0, Math.min(100, Math.floor(100 - p)));
  }

  private computeHealthWithTrends(): number {
    const now = nowSecs();
    const r5 = now - 300;
    const r10 = now - 600;
    const counts = new Map<string, { recent: number; prev: number }>();

    this.ring.each((e) => {
      if (e.level < WARN) return;
      let c = counts.get(e.signature);
      if (!c) { c = { recent: 0, prev: 0 }; counts.set(e.signature, c); }
      if (e.timestamp >= r5) c.recent++;
      else if (e.timestamp >= r10) c.prev++;
    });

    let trendingCount = 0;
    for (const [sig] of this.groups) {
      const c = counts.get(sig);
      const rc = c ? c.recent : 0;
      const pc = c ? c.prev : 0;
      if (rc > pc * 1.5 && rc >= 3) trendingCount++;
    }

    let p = 0;
    const rate = this.nTotal > 0 ? this.nErr / this.nTotal : 0;
    if (rate > 0.10) p += 40;
    else if (rate > 0.05) p += 20;
    else if (rate > 0.01) p += 10;
    if (this.lastZ > 3.0) p += 30;
    else if (this.lastZ > 2.0) p += 15;
    p += trendingCount * 5;
    return Math.max(0, Math.min(100, Math.floor(100 - p)));
  }

  private doGroup(e: Entry): void {
    let g = this.groups.get(e.signature);
    if (!g) {
      g = {
        signature: e.signature, sample: e.message, count: 0,
        recent: 0, previous: 0, firstSeen: e.timestamp, lastSeen: e.timestamp,
        rate: 0, trending: false, isNew: false, worst: e.level,
      };
      this.groups.set(e.signature, g);
    }
    g.lastSeen = e.timestamp;
    g.count++;
    if (e.level > g.worst) g.worst = e.level;

    if (this.groups.size > this.cfg.maxGroups) {
      const cut = nowSecs() - 3600;
      for (const [key, grp] of this.groups) {
        if (grp.count <= 1 && grp.lastSeen < cut) this.groups.delete(key);
      }
    }
  }

  private takeFingerprint(trigger: string, e: Entry): void {
    if (this.lastFingerprint !== 0 && e.timestamp - this.lastFingerprint < this.cfg.fingerprintCooldownSecs) return;
    this.lastFingerprint = e.timestamp;

    const fp: Fingerprint = {
      at: e.timestamp, trigger, zScore: this.lastZ,
      health: this.computeHealth(),
      errorsPerMin: this.errMin.get(this.toMin(e.timestamp)) ?? 0,
      recentEntries: [], activeErrors: [],
    };

    const recent: Entry[] = [];
    this.ring.each((re) => {
      recent.push(re);
      if (recent.length > 20) recent.shift();
    });
    fp.recentEntries = recent;

    for (const g of this.groups.values()) {
      if (g.worst >= WARN) fp.activeErrors.push({ ...g });
    }
    fp.activeErrors.sort((a, b) => b.count - a.count);
    if (fp.activeErrors.length > 10) fp.activeErrors.length = 10;

    this._fingerprints.push(fp);
    if (this._fingerprints.length > this.cfg.maxFingerprints) this._fingerprints.shift();
  }

  private doAnomaly(e: Entry, pending: Anomaly[]): void {
    const m = this.toMin(e.timestamp);
    this.errMin.set(m, (this.errMin.get(m) ?? 0) + 1);
    const prev = m - 60;
    const prevCount = this.errMin.get(prev);
    if (prevCount !== undefined) {
      this.ema.push(prevCount);
      this.zscore.push(prevCount);
    }
    if (this.zscore.samples() >= 5) {
      this.lastZ = this.zscore.score(this.errMin.get(m)!);
      if (this.lastZ > this.cfg.anomalyThreshold && this.errMin.get(m)! >= 3) {
        const a: Anomaly = {
          type: "spike",
          description: "Error spike: " + this.errMin.get(m) + "/min (z=" + this.lastZ.toFixed(1) + ")",
          score: Math.min(1.0, this.lastZ / 10.0),
          at: e.timestamp,
        };
        this.takeFingerprint(a.description, e);
        pending.push(a);
      }
    }
    const old = m - 7200;
    for (const [key] of this.errMin) {
      if (key < old) this.errMin.delete(key);
    }
  }

  private doCorrelate(e: Entry): void {
    const now = e.timestamp;
    while (this.recentSigs.length > 0 && this.recentSigs[0].t < now - this.cfg.correlationWindowSecs) {
      this.recentSigs.shift();
    }
    for (const rs of this.recentSigs) {
      if (rs.sig !== e.signature) {
        let inner = this.co.get(rs.sig);
        if (!inner) { inner = new Map(); this.co.set(rs.sig, inner); }
        inner.set(e.signature, (inner.get(e.signature) ?? 0) + 1);
      }
    }
    this.recentSigs.push({ t: now, sig: e.signature });
    this.sigN.set(e.signature, (this.sigN.get(e.signature) ?? 0) + 1);
  }

  private doEscalation(e: Entry, pending: Anomaly[]): void {
    const prev = this.sigWorst.get(e.signature);
    if (prev === undefined) { this.sigWorst.set(e.signature, e.level); return; }
    if (e.level > prev) {
      if (prev <= WARN && e.level >= ERROR) {
        const a: Anomaly = {
          type: "escalation",
          description: levelStr(prev as Level) + " \u2192 " + levelStr(e.level) + ": " + e.message,
          score: 0.7, at: e.timestamp,
        };
        this.takeFingerprint(a.description, e);
        pending.push(a);
      }
      this.sigWorst.set(e.signature, e.level);
    }
  }

  private doTrends(): void {
    const now = nowSecs();
    const r5 = now - this.cfg.trendWindowSecs;
    const r10 = now - 2 * this.cfg.trendWindowSecs;
    const counts = new Map<string, { recent: number; prev: number }>();

    this.ring.each((e) => {
      if (e.level < WARN) return;
      let c = counts.get(e.signature);
      if (!c) { c = { recent: 0, prev: 0 }; counts.set(e.signature, c); }
      if (e.timestamp >= r5) c.recent++;
      else if (e.timestamp >= r10) c.prev++;
    });

    for (const [sig, g] of this.groups) {
      const c = counts.get(sig);
      const rc = c ? c.recent : 0;
      const pc = c ? c.prev : 0;
      g.recent = rc;
      g.previous = pc;
      g.trending = rc > pc * 1.5 && rc >= 3;
      g.rate = rc / 5.0;
      if (this.tFirst > 0 && this.tLast > this.tFirst) {
        const span = this.tLast - this.tFirst;
        g.isNew = g.firstSeen >= this.tFirst + span * 0.9 && g.count >= 2;
      }
    }
  }

  // ── LOG ──────────────────────────────────────────────────

  log(lvl: Level, msg: string, ctx: Context = {}): void {
    const e: Entry = {
      level: lvl, message: msg, signature: normalize(msg),
      errorType: "", ctx, timestamp: nowSecs(),
    };

    const pendingAnomalies: Anomaly[] = [];

    this.ring.push(e);
    this.nTotal++;
    if (!this.tFirst) this.tFirst = e.timestamp;
    this.tLast = e.timestamp;

    switch (e.level) {
      case FATAL: case ERROR: this.nErr++; break;
      case WARN: this.nWarn++; break;
      case INFO: this.nInfo++; break;
      case DEBUG: this.nDebug++; break;
    }

    if (e.level >= WARN) {
      this.doGroup(e);
      this.doCorrelate(e);
      this.doEscalation(e, pendingAnomalies);
    }
    if (e.level >= ERROR) this.doAnomaly(e, pendingAnomalies);

    if (this.cbEntry) this.cbEntry(e);
    for (const a of pendingAnomalies) {
      if (this.cbAnomaly) this.cbAnomaly(a);
    }
  }

  // ── ASK ──────────────────────────────────────────────────

  health(): number { return this.computeHealthWithTrends(); }

  isAnomaly(): boolean { return this.lastZ > this.cfg.anomalyThreshold; }

  getFingerprints(): Fingerprint[] { return [...this._fingerprints]; }

  errors(secs = 600): Entry[] {
    const r: Entry[] = [];
    const cut = nowSecs() - secs;
    this.ring.since(cut, (e) => { if (e.level >= ERROR) r.push(e); });
    return r;
  }

  search(needle: string, secs?: number): Entry[];
  search(key: string, val: string, secs?: number): Entry[];
  search(a: string, b?: string | number, c?: number): Entry[] {
    if (typeof b === "string") {
      const secs = c ?? 3600;
      const r: Entry[] = [];
      const cut = nowSecs() - secs;
      this.ring.since(cut, (e) => { if (e.ctx[a] === b) r.push(e); });
      return r;
    }
    const secs = typeof b === "number" ? b : 3600;
    const r: Entry[] = [];
    const cut = nowSecs() - secs;
    this.ring.since(cut, (e) => { if (e.message.indexOf(a) !== -1) r.push(e); });
    return r;
  }

  timeseries(window = 60, span = 3600): TimePoint[] {
    if (window <= 0) window = 1;
    if (span <= 0) return [];
    const bk = new Map<number, TimePoint>();
    const cut = nowSecs() - span;
    this.ring.since(cut, (e) => {
      const b = e.timestamp - (e.timestamp % window);
      let tp = bk.get(b);
      if (!tp) { tp = { t: b, errors: 0, warns: 0, total: 0 }; bk.set(b, tp); }
      tp.total++;
      if (e.level >= ERROR) tp.errors++;
      else if (e.level === WARN) tp.warns++;
    });
    return Array.from(bk.values()).sort((a, b) => a.t - b.t);
  }

  audit(topN = 10): Report {
    this.doTrends();

    const r: Report = {
      total: this.nTotal, errors: this.nErr, warns: this.nWarn, infos: this.nInfo,
      errorRate: this.nTotal > 0 ? this.nErr / this.nTotal : 0,
      errorsPerMin: 0,
      spanSeconds: this.tLast > this.tFirst ? this.tLast - this.tFirst : 0,
      health: 0,
      anomaly: this.lastZ > this.cfg.anomalyThreshold,
      topErrors: [], anomalies: [], correlations: [],
      fingerprints: [...this._fingerprints],
      json: null as unknown as () => string,
    };

    r.errorsPerMin = r.spanSeconds > 60 ? this.nErr / (r.spanSeconds / 60) : this.nErr;

    for (const g of this.groups.values()) {
      if (g.worst >= WARN) r.topErrors.push({ ...g });
    }
    r.topErrors.sort((a, b) => a.worst !== b.worst ? b.worst - a.worst : b.count - a.count);
    if (r.topErrors.length > topN) r.topErrors.length = topN;

    if (this.lastZ > this.cfg.anomalyThreshold) {
      r.anomalies.push({
        type: "spike",
        description: "Error spike (z=" + this.lastZ.toFixed(1) + ")",
        score: Math.min(1.0, this.lastZ / 10.0), at: this.tLast,
      });
    }
    for (const g of r.topErrors) {
      if (g.isNew) r.anomalies.push({ type: "new_error", description: "New: " + g.sample, score: 0.6, at: g.firstSeen });
      if (g.trending) r.anomalies.push({
        type: "trending",
        description: "Trending (" + g.previous + "\u2192" + g.recent + "): " + g.sample,
        score: 0.5, at: g.lastSeen,
      });
    }
    r.anomaly = r.anomaly || r.anomalies.length > 0;

    for (const [aSig, inner] of this.co) {
      const cn = this.sigN.get(aSig);
      if (!cn || cn < 3) continue;
      for (const [bSig, times] of inner) {
        const conf = times / cn;
        if (conf >= 0.3 && times >= 3) {
          const ga = this.groups.get(aSig);
          const gb = this.groups.get(bSig);
          r.correlations.push({
            errorA: ga ? ga.sample : aSig,
            errorB: gb ? gb.sample : bSig,
            confidence: conf, times,
          });
        }
      }
    }
    r.correlations.sort((a, b) => b.confidence - a.confidence);

    r.health = this.computeHealth();
    r.json = () => reportToJson(r);

    return r;
  }

  // ── CONFIGURE ─────────────────────────────────────────────

  onLog(fn: (e: Entry) => void): void { this.cbEntry = fn; }
  onSpike(fn: (a: Anomaly) => void): void { this.cbAnomaly = fn; }

  // ── PERSISTENCE ───────────────────────────────────────────

  save(): string {
    const lines: string[] = ["anniewatch:1"];
    this.ring.each((e) => {
      const em = escPersist(e.message);
      let line = e.timestamp + "|" + e.level + "|" + em.length + "|" + em + "|";
      const keys = Object.keys(e.ctx);
      line += keys.length;
      for (const k of keys) {
        const ek = escPersist(k);
        const ev = escPersist(e.ctx[k]);
        line += "|" + ek.length + "|" + ek + "|" + ev.length + "|" + ev;
      }
      lines.push(line);
    });
    return lines.join("\n");
  }

  load(data: string): boolean {
    const lines = data.split("\n");
    if (lines.length === 0 || lines[0] !== "anniewatch:1") return false;
    for (let li = 1; li < lines.length; li++) {
      const line = lines[li];
      if (!line) continue;
      let pos = 0;

      let sep = line.indexOf("|", pos);
      if (sep === -1) continue;
      const ts = parseInt(line.substring(pos, sep), 10);
      pos = sep + 1;

      sep = line.indexOf("|", pos);
      if (sep === -1) continue;
      const lvl = parseInt(line.substring(pos, sep), 10) as Level;
      pos = sep + 1;
      if (lvl < 0 || lvl > 4) continue;

      sep = line.indexOf("|", pos);
      if (sep === -1) continue;
      const mlen = parseInt(line.substring(pos, sep), 10);
      pos = sep + 1;

      const msg = unescPersist(line.substring(pos, pos + mlen));
      pos += mlen + 1;

      sep = line.indexOf("|", pos);
      const cnStr = sep === -1 ? line.substring(pos) : line.substring(pos, sep);
      const cn = parseInt(cnStr, 10);
      pos = sep === -1 ? line.length : sep + 1;

      const ctx: Context = {};
      for (let ci = 0; ci < cn; ci++) {
        sep = line.indexOf("|", pos);
        if (sep === -1) break;
        const kl = parseInt(line.substring(pos, sep), 10);
        pos = sep + 1;
        const k = unescPersist(line.substring(pos, pos + kl));
        pos += kl + 1;
        sep = line.indexOf("|", pos);
        const vlStr = sep === -1 ? line.substring(pos) : line.substring(pos, sep);
        const vl = parseInt(vlStr, 10);
        pos = sep === -1 ? line.length : sep + 1;
        const v = unescPersist(line.substring(pos, pos + vl));
        pos += vl;
        if (pos < line.length && line[pos] === "|") pos++;
        ctx[k] = v;
      }

      const e: Entry = {
        level: lvl, message: msg, signature: normalize(msg),
        errorType: "", ctx, timestamp: ts,
      };

      this.ring.push(e);
      this.nTotal++;
      if (!this.tFirst || ts < this.tFirst) this.tFirst = ts;
      if (ts > this.tLast) this.tLast = ts;

      switch (e.level) {
        case FATAL: case ERROR: this.nErr++; break;
        case WARN: this.nWarn++; break;
        case INFO: this.nInfo++; break;
        default: this.nDebug++; break;
      }

      if (e.level >= WARN) {
        let g = this.groups.get(e.signature);
        if (!g) {
          g = {
            signature: e.signature, sample: e.message, count: 0,
            recent: 0, previous: 0, firstSeen: ts, lastSeen: ts,
            rate: 0, trending: false, isNew: false, worst: e.level,
          };
          this.groups.set(e.signature, g);
        }
        g.lastSeen = ts;
        g.count++;
        if (e.level > g.worst) g.worst = e.level;
      }
    }
    return true;
  }

  reset(): void {
    this.ring = new Ring<Entry>(this.cfg.bufferSize);
    this.errMin.clear();
    this.groups.clear();
    this.co.clear();
    this.sigN.clear();
    this.recentSigs = [];
    this.sigWorst.clear();
    this.nTotal = this.nErr = this.nWarn = this.nInfo = this.nDebug = 0;
    this.tFirst = this.tLast = 0;
    this.lastZ = 0;
    this.lastFingerprint = 0;
    this.ema = new EMA(0.3);
    this.zscore = new ZScore(60);
    this._fingerprints = [];
  }

  total(): number { return this.nTotal; }
  errorCount(): number { return this.nErr; }
  warnCount(): number { return this.nWarn; }
}

// =====================================================================
//  REPORT JSON
// =====================================================================

function reportToJson(r: Report): string {
  const esc = jsonEscape;
  let j = '{"health":' + r.health + ',"total":' + r.total + ',"errors":' + r.errors +
    ',"warns":' + r.warns + ',"error_rate":' + r.errorRate.toFixed(4) +
    ',"anomaly":' + r.anomaly;

  j += ',"top_errors":[';
  for (let i = 0; i < r.topErrors.length; i++) {
    if (i) j += ",";
    const g = r.topErrors[i];
    j += '{"count":' + g.count + ',"trending":' + g.trending + ',"sample":"' + esc(g.sample) + '"}';
  }

  j += '],"anomalies":[';
  for (let i = 0; i < r.anomalies.length; i++) {
    if (i) j += ",";
    j += '{"type":"' + r.anomalies[i].type + '","desc":"' + esc(r.anomalies[i].description) + '"}';
  }

  j += '],"correlations":[';
  for (let i = 0; i < r.correlations.length; i++) {
    if (i) j += ",";
    j += '{"a":"' + esc(r.correlations[i].errorA) + '","b":"' + esc(r.correlations[i].errorB) +
      '","confidence":' + r.correlations[i].confidence.toFixed(2) + '}';
  }

  j += "]}";
  return j;
}

// =====================================================================
//  TIMER
// =====================================================================

export class Timer {
  private name: string;
  private ctx: Context;
  private t0: number;
  private threshold: number;
  private done = false;
  private engine: Engine;

  constructor(name: string, slowMs = 1000, ctx: Context = {}, engine?: Engine) {
    this.name = name;
    this.ctx = ctx;
    this.t0 = nowMs();
    this.threshold = slowMs;
    this.engine = engine ?? _global;
  }

  stop(): number {
    if (this.done) return 0;
    this.done = true;
    const ms = Math.floor(nowMs() - this.t0);
    const c = { ...this.ctx, ms: String(ms) };
    if (ms >= this.threshold) {
      this.engine.log(WARN, this.name + " slow: " + ms + "ms", c);
    }
    return ms;
  }

  elapsed(): number {
    return Math.floor(nowMs() - this.t0);
  }
}

// =====================================================================
//  GLOBAL INSTANCE + MODULE-LEVEL API
// =====================================================================

const _global = new Engine();

export function log(lvl: Level, msg: string, ctx: Context = {}): void { _global.log(lvl, msg, ctx); }
export function audit(topN = 10): Report { return _global.audit(topN); }
export function health(): number { return _global.health(); }
export function isAnomaly(): boolean { return _global.isAnomaly(); }
export function fingerprints(): Fingerprint[] { return _global.getFingerprints(); }
export function errors(secs = 600): Entry[] { return _global.errors(secs); }

export function search(needle: string, secs?: number): Entry[];
export function search(key: string, val: string, secs?: number): Entry[];
export function search(a: string, b?: string | number, c?: number): Entry[] {
  if (typeof b === "string") return _global.search(a, b, c);
  return _global.search(a, b);
}

export function timeseries(window = 60, span = 3600): TimePoint[] { return _global.timeseries(window, span); }
export function onLog(fn: (e: Entry) => void): void { _global.onLog(fn); }
export function onSpike(fn: (a: Anomaly) => void): void { _global.onSpike(fn); }
export function save(): string { return _global.save(); }
export function load(data: string): boolean { return _global.load(data); }
export function reset(): void { _global.reset(); }
export function total(): number { return _global.total(); }
export function errorCount(): number { return _global.errorCount(); }
export function warnCount(): number { return _global.warnCount(); }

export function create(config?: Partial<Config>): Engine {
  return new Engine(config);
}
