// Package anniewatch provides embeddable log intelligence for Go.
//
// Zero dependencies. Drop in and go.
//
//	anniewatch.Log(anniewatch.Error, "db timeout")
//	anniewatch.Log(anniewatch.Error, "db timeout", anniewatch.Context{"host": "db-01"})
//	anniewatch.Audit()   // full report
//	anniewatch.Health()  // 0-100 score
package anniewatch

import (
	"bufio"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Level constants for log severity.
const (
	Debug = 0
	Info  = 1
	Warn  = 2
	Error = 3
	Fatal = 4
)

// LevelStr returns the string name for a level.
func LevelStr(l int) string {
	switch l {
	case Debug:
		return "DEBUG"
	case Info:
		return "INFO"
	case Warn:
		return "WARN"
	case Error:
		return "ERROR"
	case Fatal:
		return "FATAL"
	}
	return "?"
}

// Context is a set of key-value metadata attached to a log entry.
type Context map[string]string

// Config controls engine behavior. Zero values are replaced with defaults.
type Config struct {
	BufferSize              int     // default 50000
	AnomalyThreshold        float64 // default 3.0
	CorrelationWindowSecs   int     // default 60
	FingerprintCooldownSecs int     // default 60
	MaxFingerprints         int     // default 50
	MaxGroups               int     // default 2000
	TrendWindowSecs         int     // default 300
}

func applyDefaults(cfg *Config) {
	if cfg.BufferSize == 0 {
		cfg.BufferSize = 50000
	}
	if cfg.AnomalyThreshold == 0 {
		cfg.AnomalyThreshold = 3.0
	}
	if cfg.CorrelationWindowSecs == 0 {
		cfg.CorrelationWindowSecs = 60
	}
	if cfg.FingerprintCooldownSecs == 0 {
		cfg.FingerprintCooldownSecs = 60
	}
	if cfg.MaxFingerprints == 0 {
		cfg.MaxFingerprints = 50
	}
	if cfg.MaxGroups == 0 {
		cfg.MaxGroups = 2000
	}
	if cfg.TrendWindowSecs == 0 {
		cfg.TrendWindowSecs = 300
	}
}

// Entry represents a single log entry.
type Entry struct {
	Level     int       `json:"level"`
	Message   string    `json:"message"`
	Signature string    `json:"signature"`
	Ctx       Context   `json:"ctx,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

// ErrorGroup tracks a cluster of similar errors.
type ErrorGroup struct {
	Signature string    `json:"signature"`
	Sample    string    `json:"sample"`
	Count     int       `json:"count"`
	Recent    int       `json:"recent"`
	Previous  int       `json:"previous"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Rate      float64   `json:"rate"`
	Trending  bool      `json:"trending"`
	IsNew     bool      `json:"is_new"`
	Worst     int       `json:"worst"`
}

// Anomaly describes a detected anomalous condition.
type Anomaly struct {
	Type        string    `json:"type"`
	Description string    `json:"desc"`
	Score       float64   `json:"score"`
	At          time.Time `json:"at"`
}

// Correlation records two errors that co-occur within a time window.
type Correlation struct {
	ErrorA     string  `json:"a"`
	ErrorB     string  `json:"b"`
	Confidence float64 `json:"confidence"`
	Times      int     `json:"times"`
}

// TimePoint is a bucketed count for time series data.
type TimePoint struct {
	T      time.Time `json:"t"`
	Errors int       `json:"errors"`
	Warns  int       `json:"warns"`
	Total  int       `json:"total"`
}

// Fingerprint is a state snapshot captured during an anomaly.
type Fingerprint struct {
	At            time.Time    `json:"at"`
	Trigger       string       `json:"trigger"`
	ZScore        float64      `json:"z_score"`
	Health        int          `json:"health"`
	ErrorsPerMin  int          `json:"errors_per_min"`
	RecentEntries []Entry      `json:"recent_entries"`
	ActiveErrors  []ErrorGroup `json:"active_errors"`
}

// Report is the full audit output.
type Report struct {
	Total        int           `json:"total"`
	Errors       int           `json:"errors"`
	Warns        int           `json:"warns"`
	Infos        int           `json:"infos"`
	ErrorRate    float64       `json:"error_rate"`
	ErrorsPerMin float64       `json:"errors_per_min"`
	SpanSeconds  int           `json:"span_seconds"`
	Health       int           `json:"health"`
	IsAnomaly    bool          `json:"anomaly"`
	TopErrors    []ErrorGroup  `json:"top_errors"`
	Anomalies    []Anomaly     `json:"anomalies"`
	Correlations []Correlation `json:"correlations"`
	Fingerprints []Fingerprint `json:"fingerprints"`
}

// JSON returns the report as a JSON string.
func (r *Report) JSON() (string, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// ---------------------------------------------------------------------------
// Ring buffer
// ---------------------------------------------------------------------------

type ring struct {
	buf  []Entry
	head int
	cnt  int
	cap  int
}

func newRing(n int) *ring {
	if n < 1 {
		n = 1
	}
	return &ring{buf: make([]Entry, n), cap: n}
}

func (r *ring) push(e Entry) {
	r.buf[r.head] = e
	r.head = (r.head + 1) % r.cap
	if r.cnt < r.cap {
		r.cnt++
	}
}

func (r *ring) count() int { return r.cnt }

func (r *ring) each(fn func(Entry)) {
	start := 0
	if r.cnt >= r.cap {
		start = r.head
	}
	for i := 0; i < r.cnt; i++ {
		fn(r.buf[(start+i)%r.cap])
	}
}

func (r *ring) since(t time.Time, fn func(Entry)) {
	if r.cnt == 0 {
		return
	}
	start := 0
	if r.cnt >= r.cap {
		start = r.head
	}
	lo, hi := 0, r.cnt
	for lo < hi {
		mid := lo + (hi-lo)/2
		if r.buf[(start+mid)%r.cap].Timestamp.Before(t) {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	for i := lo; i < r.cnt; i++ {
		fn(r.buf[(start+i)%r.cap])
	}
}

// ---------------------------------------------------------------------------
// EMA
// ---------------------------------------------------------------------------

type ema struct {
	val   float64
	alpha float64
	ready bool
}

func newEMA(alpha float64) *ema {
	return &ema{alpha: alpha}
}

func (e *ema) push(v float64) {
	if e.ready {
		e.val = e.alpha*v + (1-e.alpha)*e.val
	} else {
		e.val = v
		e.ready = true
	}
}

// ---------------------------------------------------------------------------
// Z-Score
// ---------------------------------------------------------------------------

type zscore struct {
	window []float64
	cap    int
}

func newZScore(n int) *zscore {
	return &zscore{cap: n}
}

func (z *zscore) push(v float64) {
	z.window = append(z.window, v)
	if len(z.window) > z.cap {
		z.window = z.window[1:]
	}
}

func (z *zscore) score(v float64) float64 {
	if len(z.window) < 5 {
		return 0
	}
	sum := 0.0
	for _, x := range z.window {
		sum += x
	}
	mean := sum / float64(len(z.window))
	variance := 0.0
	for _, x := range z.window {
		variance += (x - mean) * (x - mean)
	}
	sd := math.Sqrt(variance / float64(len(z.window)))
	if sd < 0.001 {
		if v > mean {
			return 10.0
		}
		return 0
	}
	return (v - mean) / sd
}

func (z *zscore) samples() int { return len(z.window) }

// ---------------------------------------------------------------------------
// Normalizer
// ---------------------------------------------------------------------------

var (
	reUUID      = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	reTimestamp = regexp.MustCompile(`\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}[\d.:]*`)
	reURL       = regexp.MustCompile(`https?://[^\s"']+`)
	reEmail     = regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+`)
	reHex       = regexp.MustCompile(`[a-fA-F][0-9a-fA-F]{15,}`)
	reJSON      = regexp.MustCompile(`\{["\s]*"[^}]*\}`)
	rePath      = regexp.MustCompile(`(?:/[a-zA-Z][^\s"')]*(?:/[^\s"')]+){2,})|(?:[a-zA-Z]:\\[^\s"')]+(?:\\[^\s"')]+){2,})`)
	reIP        = regexp.MustCompile(`\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b`)
	reBigNum    = regexp.MustCompile(`\b\d{4,}\b`)
)

func isValidIP(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if len(p) == 0 || len(p) > 3 {
			return false
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return false
		}
	}
	return true
}

// Normalize collapses variable parts of a message so similar errors group together.
func Normalize(msg string) string {
	s := msg
	s = reJSON.ReplaceAllString(s, "<JSON>")
	s = reURL.ReplaceAllString(s, "<URL>")
	s = rePath.ReplaceAllString(s, "<PATH>")
	s = reUUID.ReplaceAllString(s, "<UUID>")
	s = reTimestamp.ReplaceAllString(s, "<TS>")
	s = reIP.ReplaceAllStringFunc(s, func(m string) string {
		if isValidIP(m) {
			return "<IP>"
		}
		return m
	})
	s = reEmail.ReplaceAllString(s, "<EMAIL>")
	s = reHex.ReplaceAllString(s, "<HEX>")
	s = reBigNum.ReplaceAllString(s, "<N>")
	return s
}

// ---------------------------------------------------------------------------
// Persistence helpers
// ---------------------------------------------------------------------------

func escPersist(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case 0x01:
			b.WriteByte(0x01)
			b.WriteByte(0x01)
		case '\n':
			b.WriteByte(0x01)
			b.WriteByte('n')
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func unescPersist(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == 0x01 && i+1 < len(s) {
			i++
			if s[i] == 0x01 {
				b.WriteByte(0x01)
			} else if s[i] == 'n' {
				b.WriteByte('\n')
			} else {
				b.WriteByte(0x01)
				b.WriteByte(s[i])
			}
		} else {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// ---------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------

// Engine is the core log intelligence processor. It is safe for concurrent use.
type Engine struct {
	mu  sync.RWMutex
	cfg Config
	r   *ring

	// minute buckets for anomaly detection
	errMin map[int64]int

	// error groups
	groups map[string]*ErrorGroup

	// counts
	nTotal, nErr, nWarn, nInfo, nDebug int
	tFirst, tLast                      time.Time

	// anomaly
	ema   *ema
	zs    *zscore
	lastZ float64

	// correlation
	co         map[string]map[string]int
	sigN       map[string]int
	recentSigs []sigEntry

	// escalation
	sigWorst map[string]int

	// fingerprints
	fingerprints    []Fingerprint
	lastFingerprint time.Time
}

type sigEntry struct {
	t   time.Time
	sig string
}

// NewEngine creates a new Engine with the given config.
func NewEngine(cfg Config) *Engine {
	applyDefaults(&cfg)
	return &Engine{
		cfg:      cfg,
		r:        newRing(cfg.BufferSize),
		errMin:   make(map[int64]int),
		groups:   make(map[string]*ErrorGroup),
		ema:      newEMA(0.3),
		zs:       newZScore(60),
		co:       make(map[string]map[string]int),
		sigN:     make(map[string]int),
		sigWorst: make(map[string]int),
	}
}

func toMin(t time.Time) int64 {
	return t.Unix() - (t.Unix() % 60)
}

func (e *Engine) computeHealth() int {
	p := 0.0
	rate := 0.0
	if e.nTotal > 0 {
		rate = float64(e.nErr) / float64(e.nTotal)
	}
	if rate > 0.10 {
		p += 40
	} else if rate > 0.05 {
		p += 20
	} else if rate > 0.01 {
		p += 10
	}
	if e.lastZ > e.cfg.AnomalyThreshold {
		p += 30
	} else if e.lastZ > e.cfg.AnomalyThreshold*2.0/3.0 {
		p += 15
	}
	for _, g := range e.groups {
		if g.Trending {
			p += 5
		}
	}
	h := int(100 - p)
	if h < 0 {
		h = 0
	}
	if h > 100 {
		h = 100
	}
	return h
}

func (e *Engine) computeHealthWithTrends() int {
	now := time.Now()
	r5 := now.Add(-time.Duration(e.cfg.TrendWindowSecs) * time.Second)
	r10 := now.Add(-time.Duration(2*e.cfg.TrendWindowSecs) * time.Second)

	type pair struct{ recent, previous int }
	counts := make(map[string]*pair)
	e.r.each(func(ent Entry) {
		if ent.Level < Warn {
			return
		}
		p, ok := counts[ent.Signature]
		if !ok {
			p = &pair{}
			counts[ent.Signature] = p
		}
		if !ent.Timestamp.Before(r5) {
			p.recent++
		} else if !ent.Timestamp.Before(r10) {
			p.previous++
		}
	})

	trendingCount := 0
	for sig := range e.groups {
		p := counts[sig]
		rc, pc := 0, 0
		if p != nil {
			rc = p.recent
			pc = p.previous
		}
		if rc > int(float64(pc)*1.5) && rc >= 3 {
			trendingCount++
		}
	}

	pen := 0.0
	rate := 0.0
	if e.nTotal > 0 {
		rate = float64(e.nErr) / float64(e.nTotal)
	}
	if rate > 0.10 {
		pen += 40
	} else if rate > 0.05 {
		pen += 20
	} else if rate > 0.01 {
		pen += 10
	}
	if e.lastZ > 3.0 {
		pen += 30
	} else if e.lastZ > 2.0 {
		pen += 15
	}
	pen += float64(trendingCount) * 5

	h := int(100 - pen)
	if h < 0 {
		h = 0
	}
	if h > 100 {
		h = 100
	}
	return h
}

func (e *Engine) doGroup(ent *Entry) {
	g, ok := e.groups[ent.Signature]
	if !ok {
		g = &ErrorGroup{
			Signature: ent.Signature,
			Sample:    ent.Message,
			FirstSeen: ent.Timestamp,
			Worst:     ent.Level,
		}
		e.groups[ent.Signature] = g
	}
	g.LastSeen = ent.Timestamp
	g.Count++
	if ent.Level > g.Worst {
		g.Worst = ent.Level
	}
	if len(e.groups) > e.cfg.MaxGroups {
		cut := time.Now().Add(-time.Hour)
		for sig, grp := range e.groups {
			if grp.Count <= 1 && grp.LastSeen.Before(cut) {
				delete(e.groups, sig)
			}
		}
	}
}

func (e *Engine) takeFingerprint(trigger string, ent *Entry) {
	if !e.lastFingerprint.IsZero() && ent.Timestamp.Sub(e.lastFingerprint) < time.Duration(e.cfg.FingerprintCooldownSecs)*time.Second {
		return
	}
	e.lastFingerprint = ent.Timestamp

	fp := Fingerprint{
		At:      ent.Timestamp,
		Trigger: trigger,
		ZScore:  e.lastZ,
		Health:  e.computeHealth(),
	}

	m := toMin(ent.Timestamp)
	if v, ok := e.errMin[m]; ok {
		fp.ErrorsPerMin = v
	}

	var recent []Entry
	e.r.each(func(re Entry) {
		recent = append(recent, re)
		if len(recent) > 20 {
			recent = recent[1:]
		}
	})
	fp.RecentEntries = recent

	for _, g := range e.groups {
		if g.Worst >= Warn {
			cp := *g
			fp.ActiveErrors = append(fp.ActiveErrors, cp)
		}
	}
	sort.Slice(fp.ActiveErrors, func(i, j int) bool {
		return fp.ActiveErrors[i].Count > fp.ActiveErrors[j].Count
	})
	if len(fp.ActiveErrors) > 10 {
		fp.ActiveErrors = fp.ActiveErrors[:10]
	}

	e.fingerprints = append(e.fingerprints, fp)
	if len(e.fingerprints) > e.cfg.MaxFingerprints {
		e.fingerprints = e.fingerprints[1:]
	}
}

func (e *Engine) doAnomaly(ent *Entry) {
	m := toMin(ent.Timestamp)
	e.errMin[m]++

	prev := m - 60
	if v, ok := e.errMin[prev]; ok {
		e.ema.push(float64(v))
		e.zs.push(float64(v))
	}

	if e.zs.samples() >= 5 {
		e.lastZ = e.zs.score(float64(e.errMin[m]))
		if e.lastZ > e.cfg.AnomalyThreshold && e.errMin[m] >= 3 {
			desc := fmt.Sprintf("Error spike: %d/min (z=%.1f)", e.errMin[m], e.lastZ)
			e.takeFingerprint(desc, ent)
		}
	}

	old := m - 7200
	for k := range e.errMin {
		if k < old {
			delete(e.errMin, k)
		}
	}
}

func (e *Engine) doCorrelate(ent *Entry) {
	now := ent.Timestamp
	cutoff := now.Add(-time.Duration(e.cfg.CorrelationWindowSecs) * time.Second)

	i := 0
	for i < len(e.recentSigs) && e.recentSigs[i].t.Before(cutoff) {
		i++
	}
	if i > 0 {
		e.recentSigs = e.recentSigs[i:]
	}

	for _, rs := range e.recentSigs {
		if rs.sig != ent.Signature {
			if e.co[rs.sig] == nil {
				e.co[rs.sig] = make(map[string]int)
			}
			e.co[rs.sig][ent.Signature]++
		}
	}
	e.recentSigs = append(e.recentSigs, sigEntry{t: now, sig: ent.Signature})
	e.sigN[ent.Signature]++
}

func (e *Engine) doEscalation(ent *Entry) {
	prev, ok := e.sigWorst[ent.Signature]
	if !ok {
		e.sigWorst[ent.Signature] = ent.Level
		return
	}
	if ent.Level > prev {
		if prev <= Warn && ent.Level >= Error {
			desc := LevelStr(prev) + " \u2192 " + LevelStr(ent.Level) + ": " + ent.Message
			e.takeFingerprint(desc, ent)
		}
		e.sigWorst[ent.Signature] = ent.Level
	}
}

func (e *Engine) doTrends() {
	now := time.Now()
	r5 := now.Add(-time.Duration(e.cfg.TrendWindowSecs) * time.Second)
	r10 := now.Add(-time.Duration(2*e.cfg.TrendWindowSecs) * time.Second)

	type pair struct{ recent, previous int }
	counts := make(map[string]*pair)
	e.r.each(func(ent Entry) {
		if ent.Level < Warn {
			return
		}
		p, ok := counts[ent.Signature]
		if !ok {
			p = &pair{}
			counts[ent.Signature] = p
		}
		if !ent.Timestamp.Before(r5) {
			p.recent++
		} else if !ent.Timestamp.Before(r10) {
			p.previous++
		}
	})

	for sig, g := range e.groups {
		p := counts[sig]
		rc, pc := 0, 0
		if p != nil {
			rc = p.recent
			pc = p.previous
		}
		g.Recent = rc
		g.Previous = pc
		g.Trending = rc > int(float64(pc)*1.5) && rc >= 3
		g.Rate = float64(rc) / 5.0
		if !e.tFirst.IsZero() && e.tLast.After(e.tFirst) {
			span := e.tLast.Sub(e.tFirst)
			g.IsNew = !g.FirstSeen.Before(e.tFirst.Add(time.Duration(float64(span)*0.9))) && g.Count >= 2
		}
	}
}

// Log ingests a log entry.
func (e *Engine) Log(level int, msg string, ctx ...Context) {
	var c Context
	if len(ctx) > 0 {
		c = ctx[0]
	}

	ent := Entry{
		Level:     level,
		Message:   msg,
		Signature: Normalize(msg),
		Ctx:       c,
		Timestamp: time.Now(),
	}

	e.mu.Lock()
	e.ingest(&ent)
	e.mu.Unlock()
}

// LogAt ingests a log entry with a specific timestamp.
func (e *Engine) LogAt(level int, msg string, ts time.Time, ctx ...Context) {
	var c Context
	if len(ctx) > 0 {
		c = ctx[0]
	}

	ent := Entry{
		Level:     level,
		Message:   msg,
		Signature: Normalize(msg),
		Ctx:       c,
		Timestamp: ts,
	}

	e.mu.Lock()
	e.ingest(&ent)
	e.mu.Unlock()
}

func (e *Engine) ingest(ent *Entry) {
	e.r.push(*ent)
	e.nTotal++
	if e.tFirst.IsZero() {
		e.tFirst = ent.Timestamp
	}
	e.tLast = ent.Timestamp

	switch ent.Level {
	case Fatal, Error:
		e.nErr++
	case Warn:
		e.nWarn++
	case Info:
		e.nInfo++
	case Debug:
		e.nDebug++
	}

	if ent.Level >= Warn {
		e.doGroup(ent)
		e.doCorrelate(ent)
		e.doEscalation(ent)
	}
	if ent.Level >= Error {
		e.doAnomaly(ent)
	}
}

// Health returns a score from 0 (worst) to 100 (best).
func (e *Engine) Health() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.computeHealthWithTrends()
}

// IsAnomaly returns true if current error rate exceeds the anomaly threshold.
func (e *Engine) IsAnomaly() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.lastZ > e.cfg.AnomalyThreshold
}

// GetFingerprints returns all captured fingerprints.
func (e *Engine) GetFingerprints() []Fingerprint {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]Fingerprint, len(e.fingerprints))
	copy(out, e.fingerprints)
	return out
}

// Errors returns error entries from the last secs seconds.
func (e *Engine) Errors(secs int) []Entry {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var result []Entry
	cut := time.Now().Add(-time.Duration(secs) * time.Second)
	e.r.since(cut, func(ent Entry) {
		if ent.Level >= Error {
			result = append(result, ent)
		}
	})
	return result
}

// Search returns entries whose message contains needle within the last secs seconds.
func (e *Engine) Search(needle string, secs int) []Entry {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var result []Entry
	cut := time.Now().Add(-time.Duration(secs) * time.Second)
	e.r.since(cut, func(ent Entry) {
		if strings.Contains(ent.Message, needle) {
			result = append(result, ent)
		}
	})
	return result
}

// SearchContext returns entries with matching context key/value within the last secs seconds.
func (e *Engine) SearchContext(key, val string, secs int) []Entry {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var result []Entry
	cut := time.Now().Add(-time.Duration(secs) * time.Second)
	e.r.since(cut, func(ent Entry) {
		if ent.Ctx != nil && ent.Ctx[key] == val {
			result = append(result, ent)
		}
	})
	return result
}

// TimeSeries returns bucketed counts.
func (e *Engine) TimeSeries(window, span int) []TimePoint {
	if window <= 0 {
		window = 1
	}
	if span <= 0 {
		return nil
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	buckets := make(map[int64]*TimePoint)
	cut := time.Now().Add(-time.Duration(span) * time.Second)
	e.r.since(cut, func(ent Entry) {
		b := ent.Timestamp.Unix() - (ent.Timestamp.Unix() % int64(window))
		tp, ok := buckets[b]
		if !ok {
			tp = &TimePoint{T: time.Unix(b, 0)}
			buckets[b] = tp
		}
		tp.Total++
		if ent.Level >= Error {
			tp.Errors++
		} else if ent.Level == Warn {
			tp.Warns++
		}
	})

	var result []TimePoint
	for _, tp := range buckets {
		result = append(result, *tp)
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].T.Before(result[j].T)
	})
	return result
}

// Audit generates a full report with up to 10 error groups.
func (e *Engine) Audit() Report {
	return e.AuditN(10)
}

// AuditN generates a report with up to topN error groups.
func (e *Engine) AuditN(topN int) Report {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.doTrends()

	r := Report{
		Total:  e.nTotal,
		Errors: e.nErr,
		Warns:  e.nWarn,
		Infos:  e.nInfo,
	}
	if e.nTotal > 0 {
		r.ErrorRate = float64(e.nErr) / float64(e.nTotal)
	}
	if e.tLast.After(e.tFirst) {
		r.SpanSeconds = int(e.tLast.Sub(e.tFirst).Seconds())
	}
	if r.SpanSeconds > 60 {
		r.ErrorsPerMin = float64(e.nErr) / (float64(r.SpanSeconds) / 60.0)
	} else {
		r.ErrorsPerMin = float64(e.nErr)
	}
	r.IsAnomaly = e.lastZ > e.cfg.AnomalyThreshold

	for _, g := range e.groups {
		if g.Worst >= Warn {
			cp := *g
			r.TopErrors = append(r.TopErrors, cp)
		}
	}
	sort.Slice(r.TopErrors, func(i, j int) bool {
		if r.TopErrors[i].Worst != r.TopErrors[j].Worst {
			return r.TopErrors[i].Worst > r.TopErrors[j].Worst
		}
		return r.TopErrors[i].Count > r.TopErrors[j].Count
	})
	if len(r.TopErrors) > topN {
		r.TopErrors = r.TopErrors[:topN]
	}

	if e.lastZ > e.cfg.AnomalyThreshold {
		r.Anomalies = append(r.Anomalies, Anomaly{
			Type:        "spike",
			Description: fmt.Sprintf("Error spike (z=%.1f)", e.lastZ),
			Score:       math.Min(1.0, e.lastZ/10.0),
			At:          e.tLast,
		})
	}
	for _, g := range r.TopErrors {
		if g.IsNew {
			r.Anomalies = append(r.Anomalies, Anomaly{
				Type:        "new_error",
				Description: "New: " + g.Sample,
				Score:       0.6,
				At:          g.FirstSeen,
			})
		}
		if g.Trending {
			r.Anomalies = append(r.Anomalies, Anomaly{
				Type:        "trending",
				Description: fmt.Sprintf("Trending (%d\u2192%d): %s", g.Previous, g.Recent, g.Sample),
				Score:       0.5,
				At:          g.LastSeen,
			})
		}
	}
	r.IsAnomaly = r.IsAnomaly || len(r.Anomalies) > 0

	for a, bmap := range e.co {
		cn, ok := e.sigN[a]
		if !ok || cn < 3 {
			continue
		}
		for b, times := range bmap {
			conf := float64(times) / float64(cn)
			if conf >= 0.3 && times >= 3 {
				c := Correlation{
					Confidence: conf,
					Times:      times,
				}
				if ga, ok := e.groups[a]; ok {
					c.ErrorA = ga.Sample
				} else {
					c.ErrorA = a
				}
				if gb, ok := e.groups[b]; ok {
					c.ErrorB = gb.Sample
				} else {
					c.ErrorB = b
				}
				r.Correlations = append(r.Correlations, c)
			}
		}
	}
	sort.Slice(r.Correlations, func(i, j int) bool {
		return r.Correlations[i].Confidence > r.Correlations[j].Confidence
	})

	r.Health = e.computeHealth()
	r.Fingerprints = make([]Fingerprint, len(e.fingerprints))
	copy(r.Fingerprints, e.fingerprints)

	return r
}

// Save persists engine state to a file.
func (e *Engine) Save(path string) error {
	e.mu.RLock()
	defer e.mu.RUnlock()

	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	w := bufio.NewWriter(f)
	w.WriteString("anniewatch:1\n")

	e.r.each(func(ent Entry) {
		em := escPersist(ent.Message)
		line := fmt.Sprintf("%d|%d|%d|%s|%d", ent.Timestamp.Unix(), ent.Level, len(em), em, len(ent.Ctx))
		w.WriteString(line)
		for k, v := range ent.Ctx {
			ek := escPersist(k)
			ev := escPersist(v)
			w.WriteString(fmt.Sprintf("|%d|%s|%d|%s", len(ek), ek, len(ev), ev))
		}
		w.WriteString("\n")
	})
	return w.Flush()
}

// Load restores engine state from a file.
func (e *Engine) Load(path string) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)

	if !scanner.Scan() {
		return fmt.Errorf("empty file")
	}
	header := scanner.Text()
	if header != "anniewatch:1" {
		return fmt.Errorf("invalid header: %s", header)
	}

	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}

		parts := strings.SplitN(line, "|", 4)
		if len(parts) < 4 {
			continue
		}
		ts, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil {
			continue
		}
		lvl, err := strconv.Atoi(parts[1])
		if err != nil || lvl < 0 || lvl > 4 {
			continue
		}
		mlen, err := strconv.Atoi(parts[2])
		if err != nil {
			continue
		}

		rest := parts[3]
		if len(rest) < mlen {
			continue
		}
		msg := unescPersist(rest[:mlen])
		rest = rest[mlen:]

		if len(rest) > 0 && rest[0] == '|' {
			rest = rest[1:]
		}

		ctxParts := strings.SplitN(rest, "|", 2)
		cn, err := strconv.Atoi(ctxParts[0])
		if err != nil {
			cn = 0
		}
		rest = ""
		if len(ctxParts) > 1 {
			rest = ctxParts[1]
		}

		ctx := make(Context)
		for i := 0; i < cn; i++ {
			p := strings.SplitN(rest, "|", 2)
			if len(p) < 2 {
				break
			}
			kl, err := strconv.Atoi(p[0])
			if err != nil {
				break
			}
			rest = p[1]
			if len(rest) < kl {
				break
			}
			k := unescPersist(rest[:kl])
			rest = rest[kl:]
			if len(rest) > 0 && rest[0] == '|' {
				rest = rest[1:]
			}

			p = strings.SplitN(rest, "|", 2)
			if len(p) < 2 {
				break
			}
			vl, err := strconv.Atoi(p[0])
			if err != nil {
				break
			}
			rest = p[1]
			if len(rest) < vl {
				break
			}
			v := unescPersist(rest[:vl])
			rest = rest[vl:]
			if len(rest) > 0 && rest[0] == '|' {
				rest = rest[1:]
			}

			ctx[k] = v
		}

		timestamp := time.Unix(ts, 0)
		ent := Entry{
			Level:     lvl,
			Message:   msg,
			Signature: Normalize(msg),
			Ctx:       ctx,
			Timestamp: timestamp,
		}

		e.r.push(ent)
		e.nTotal++
		if e.tFirst.IsZero() || timestamp.Before(e.tFirst) {
			e.tFirst = timestamp
		}
		if timestamp.After(e.tLast) {
			e.tLast = timestamp
		}

		switch lvl {
		case Fatal, Error:
			e.nErr++
		case Warn:
			e.nWarn++
		case Info:
			e.nInfo++
		default:
			e.nDebug++
		}

		if lvl >= Warn {
			g, ok := e.groups[ent.Signature]
			if !ok {
				g = &ErrorGroup{
					Signature: ent.Signature,
					Sample:    ent.Message,
					FirstSeen: timestamp,
					Worst:     lvl,
				}
				e.groups[ent.Signature] = g
			}
			g.LastSeen = timestamp
			g.Count++
			if lvl > g.Worst {
				g.Worst = lvl
			}
		}
	}
	return scanner.Err()
}

// Reset clears all state.
func (e *Engine) Reset() {
	e.mu.Lock()
	defer e.mu.Unlock()

	cap := e.r.cap
	e.r = newRing(cap)
	e.errMin = make(map[int64]int)
	e.groups = make(map[string]*ErrorGroup)
	e.co = make(map[string]map[string]int)
	e.sigN = make(map[string]int)
	e.recentSigs = nil
	e.sigWorst = make(map[string]int)
	e.nTotal, e.nErr, e.nWarn, e.nInfo, e.nDebug = 0, 0, 0, 0, 0
	e.tFirst = time.Time{}
	e.tLast = time.Time{}
	e.lastZ = 0
	e.lastFingerprint = time.Time{}
	e.ema = newEMA(0.3)
	e.zs = newZScore(60)
	e.fingerprints = nil
}

// Total returns the total number of ingested entries.
func (e *Engine) Total() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.nTotal
}

// ErrorCount returns the count of error/fatal entries.
func (e *Engine) ErrorCount() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.nErr
}

// WarnCount returns the count of warn entries.
func (e *Engine) WarnCount() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.nWarn
}

// ---------------------------------------------------------------------------
// Timer
// ---------------------------------------------------------------------------

// Timer measures elapsed time and logs a warning if it exceeds a threshold.
type Timer struct {
	name        string
	ctx         Context
	t0          time.Time
	thresholdMs int
	done        bool
	engine      *Engine
}

// NewTimer creates a timer that logs to the default engine if slow.
func NewTimer(name string, thresholdMs int, ctx ...Context) *Timer {
	var c Context
	if len(ctx) > 0 {
		c = ctx[0]
	}
	return &Timer{
		name:        name,
		ctx:         c,
		t0:          time.Now(),
		thresholdMs: thresholdMs,
		engine:      defaultEngine,
	}
}

// NewTimerFor creates a timer that logs to a specific engine if slow.
func NewTimerFor(e *Engine, name string, thresholdMs int, ctx ...Context) *Timer {
	var c Context
	if len(ctx) > 0 {
		c = ctx[0]
	}
	return &Timer{
		name:        name,
		ctx:         c,
		t0:          time.Now(),
		thresholdMs: thresholdMs,
		engine:      e,
	}
}

// Stop ends the timer and returns elapsed milliseconds. Logs a warning if slow.
func (t *Timer) Stop() int {
	if t.done {
		return 0
	}
	t.done = true
	ms := int(time.Since(t.t0).Milliseconds())
	if ms >= t.thresholdMs {
		c := make(Context)
		for k, v := range t.ctx {
			c[k] = v
		}
		c["ms"] = strconv.Itoa(ms)
		t.engine.Log(Warn, t.name+" slow: "+strconv.Itoa(ms)+"ms", c)
	}
	return ms
}

// Elapsed returns the current elapsed milliseconds without stopping.
func (t *Timer) Elapsed() int {
	return int(time.Since(t.t0).Milliseconds())
}

// ---------------------------------------------------------------------------
// Module-level API using default engine
// ---------------------------------------------------------------------------

var defaultEngine = NewEngine(Config{})

// Log adds a log entry to the default engine.
func Log(level int, msg string, ctx ...Context) {
	defaultEngine.Log(level, msg, ctx...)
}

// Audit generates a full report from the default engine.
func Audit() Report {
	return defaultEngine.Audit()
}

// Health returns the health score from the default engine.
func Health() int {
	return defaultEngine.Health()
}

// IsAnomaly checks the default engine for anomalies.
func IsAnomaly() bool {
	return defaultEngine.IsAnomaly()
}

// Errors returns recent errors from the default engine.
func Errors(secs int) []Entry {
	return defaultEngine.Errors(secs)
}

// Search finds matching entries in the default engine.
func Search(needle string, secs int) []Entry {
	return defaultEngine.Search(needle, secs)
}

// SearchCtx finds entries with matching context in the default engine.
func SearchCtx(key, val string, secs int) []Entry {
	return defaultEngine.SearchContext(key, val, secs)
}

// TimeSeries returns bucketed counts from the default engine.
func TimeSeries(window, span int) []TimePoint {
	return defaultEngine.TimeSeries(window, span)
}

// Fingerprints returns all captured fingerprints from the default engine.
func Fingerprints() []Fingerprint {
	return defaultEngine.GetFingerprints()
}

// Save persists the default engine state.
func Save(path string) error {
	return defaultEngine.Save(path)
}

// Load restores the default engine state.
func Load(path string) error {
	return defaultEngine.Load(path)
}

// ResetDefault clears the default engine.
func ResetDefault() {
	defaultEngine.Reset()
}
