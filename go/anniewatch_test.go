package anniewatch

import (
	"encoding/json"
	"os"
	"sync"
	"testing"
	"time"
)

func TestBasicLogging(t *testing.T) {
	e := NewEngine(Config{BufferSize: 1000})
	e.Log(Info, "hello world")
	e.Log(Error, "db timeout")
	e.Log(Warn, "disk usage high")
	e.Log(Debug, "verbose debug")

	if e.Total() != 4 {
		t.Fatalf("expected 4 total, got %d", e.Total())
	}
	if e.ErrorCount() != 1 {
		t.Fatalf("expected 1 error, got %d", e.ErrorCount())
	}
	if e.WarnCount() != 1 {
		t.Fatalf("expected 1 warn, got %d", e.WarnCount())
	}
}

func TestLogWithContext(t *testing.T) {
	e := NewEngine(Config{BufferSize: 1000})
	e.Log(Error, "timeout", Context{"host": "db-01", "region": "us-east"})

	results := e.SearchContext("host", "db-01", 3600)
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].Ctx["region"] != "us-east" {
		t.Fatalf("expected region us-east, got %s", results[0].Ctx["region"])
	}
}

func TestNormalizeIP(t *testing.T) {
	cases := []struct{ in, want string }{
		{"Connection from 192.168.1.1 refused", "Connection from <IP> refused"},
		{"host 10.0.0.255 down", "host <IP> down"},
		{"bad 999.999.999.999 addr", "bad 999.999.999.999 addr"},
	}
	for _, c := range cases {
		got := Normalize(c.in)
		if got != c.want {
			t.Errorf("Normalize(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestNormalizeURL(t *testing.T) {
	got := Normalize("Failed to fetch https://api.example.com/v2/users")
	want := "Failed to fetch <URL>"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestNormalizeUUID(t *testing.T) {
	got := Normalize("User 550e8400-e29b-41d4-a716-446655440000 not found")
	want := "User <UUID> not found"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestNormalizeTimestamp(t *testing.T) {
	got := Normalize("Event at 2024-01-15T14:30:00.123")
	want := "Event at <TS>"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestNormalizePath(t *testing.T) {
	got := Normalize("Error in /var/log/app/error.log")
	want := "Error in <PATH>"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestNormalizeEmail(t *testing.T) {
	got := Normalize("User alice@example.com logged in")
	want := "User <EMAIL> logged in"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestNormalizeHex(t *testing.T) {
	got := Normalize("Token abcdef0123456789a is invalid")
	want := "Token <HEX> is invalid"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestNormalizeJSON(t *testing.T) {
	got := Normalize(`Failed with {"error": "timeout", "code": 500}`)
	want := "Failed with <JSON>"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestNormalizeNumber(t *testing.T) {
	got := Normalize("Request 123456 failed")
	want := "Request <N> failed"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	// Small numbers should not be replaced
	got2 := Normalize("Error code 404")
	if got2 != "Error code 404" {
		t.Errorf("small number should not be replaced, got %q", got2)
	}
}

func TestErrorGrouping(t *testing.T) {
	e := NewEngine(Config{BufferSize: 1000})
	e.Log(Error, "Connection from 192.168.1.1 refused")
	e.Log(Error, "Connection from 10.0.0.1 refused")
	e.Log(Error, "Connection from 172.16.0.1 refused")

	report := e.Audit()
	// All three should group under the same normalized signature
	if len(report.TopErrors) != 1 {
		t.Fatalf("expected 1 error group, got %d", len(report.TopErrors))
	}
	if report.TopErrors[0].Count != 3 {
		t.Fatalf("expected count 3, got %d", report.TopErrors[0].Count)
	}
}

func TestSearch(t *testing.T) {
	e := NewEngine(Config{BufferSize: 1000})
	e.Log(Info, "user logged in")
	e.Log(Error, "db timeout on query")
	e.Log(Info, "user logged out")
	e.Log(Error, "db connection lost")

	results := e.Search("db", 3600)
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
}

func TestAuditReport(t *testing.T) {
	e := NewEngine(Config{BufferSize: 1000})
	e.Log(Info, "startup")
	e.Log(Error, "db timeout")
	e.Log(Warn, "disk full")
	e.Log(Info, "request handled")

	report := e.Audit()
	if report.Total != 4 {
		t.Fatalf("expected total 4, got %d", report.Total)
	}
	if report.Errors != 1 {
		t.Fatalf("expected errors 1, got %d", report.Errors)
	}
	if report.Warns != 1 {
		t.Fatalf("expected warns 1, got %d", report.Warns)
	}
	if report.Infos != 2 {
		t.Fatalf("expected infos 2, got %d", report.Infos)
	}
}

func TestHealthScore(t *testing.T) {
	e := NewEngine(Config{BufferSize: 1000})
	// All info logs -> health should be 100
	for i := 0; i < 100; i++ {
		e.Log(Info, "all good")
	}
	h := e.Health()
	if h != 100 {
		t.Fatalf("expected health 100 for all-info logs, got %d", h)
	}

	// Add some errors
	e2 := NewEngine(Config{BufferSize: 1000})
	for i := 0; i < 50; i++ {
		e2.Log(Info, "ok")
	}
	for i := 0; i < 50; i++ {
		e2.Log(Error, "fail")
	}
	h2 := e2.Health()
	if h2 >= 100 {
		t.Fatalf("expected health < 100 with 50%% errors, got %d", h2)
	}
}

func TestJSONExport(t *testing.T) {
	e := NewEngine(Config{BufferSize: 1000})
	e.Log(Info, "hello")
	e.Log(Error, "oops")

	report := e.Audit()
	js, err := report.JSON()
	if err != nil {
		t.Fatalf("JSON() error: %v", err)
	}

	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(js), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if parsed["total"].(float64) != 2 {
		t.Fatalf("expected total 2 in JSON, got %v", parsed["total"])
	}
}

func TestSaveLoad(t *testing.T) {
	tmp := t.TempDir()
	path := tmp + "/test.dat"

	e := NewEngine(Config{BufferSize: 1000})
	e.Log(Error, "db timeout", Context{"host": "db-01"})
	e.Log(Info, "request ok")
	e.Log(Warn, "disk usage high")

	if err := e.Save(path); err != nil {
		t.Fatalf("Save error: %v", err)
	}

	// Verify file exists
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("file not created: %v", err)
	}

	e2 := NewEngine(Config{BufferSize: 1000})
	if err := e2.Load(path); err != nil {
		t.Fatalf("Load error: %v", err)
	}
	if e2.Total() != 3 {
		t.Fatalf("expected 3 total after load, got %d", e2.Total())
	}
	if e2.ErrorCount() != 1 {
		t.Fatalf("expected 1 error after load, got %d", e2.ErrorCount())
	}
	if e2.WarnCount() != 1 {
		t.Fatalf("expected 1 warn after load, got %d", e2.WarnCount())
	}
}

func TestSaveLoadWithNewlines(t *testing.T) {
	tmp := t.TempDir()
	path := tmp + "/newline.dat"

	e := NewEngine(Config{BufferSize: 1000})
	e.Log(Error, "line1\nline2\nline3")

	if err := e.Save(path); err != nil {
		t.Fatalf("Save error: %v", err)
	}

	e2 := NewEngine(Config{BufferSize: 1000})
	if err := e2.Load(path); err != nil {
		t.Fatalf("Load error: %v", err)
	}
	results := e2.Search("line1", 3600)
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].Message != "line1\nline2\nline3" {
		t.Fatalf("message mismatch: %q", results[0].Message)
	}
}

func TestTimer(t *testing.T) {
	e := NewEngine(Config{BufferSize: 1000})
	timer := NewTimerFor(e, "test_op", 10, Context{"op": "test"})

	// Should have some elapsed time
	el := timer.Elapsed()
	if el < 0 {
		t.Fatalf("elapsed should be >= 0, got %d", el)
	}

	time.Sleep(15 * time.Millisecond)
	ms := timer.Stop()
	if ms < 10 {
		t.Fatalf("expected >= 10ms, got %d", ms)
	}

	// Timer was slow (threshold 10ms), so a warn should have been logged
	if e.WarnCount() < 1 {
		t.Fatalf("expected warn from slow timer, got %d warns", e.WarnCount())
	}

	// Stop again should return 0
	ms2 := timer.Stop()
	if ms2 != 0 {
		t.Fatalf("second stop should return 0, got %d", ms2)
	}
}

func TestTimerFast(t *testing.T) {
	e := NewEngine(Config{BufferSize: 1000})
	timer := NewTimerFor(e, "fast_op", 5000)
	timer.Stop()

	// Should NOT have logged a warning
	if e.WarnCount() != 0 {
		t.Fatalf("expected 0 warns for fast timer, got %d", e.WarnCount())
	}
}

func TestConfig(t *testing.T) {
	cfg := Config{}
	applyDefaults(&cfg)
	if cfg.BufferSize != 50000 {
		t.Fatalf("expected default BufferSize 50000, got %d", cfg.BufferSize)
	}
	if cfg.AnomalyThreshold != 3.0 {
		t.Fatalf("expected default AnomalyThreshold 3.0, got %f", cfg.AnomalyThreshold)
	}
	if cfg.CorrelationWindowSecs != 60 {
		t.Fatalf("expected default CorrelationWindowSecs 60, got %d", cfg.CorrelationWindowSecs)
	}
	if cfg.FingerprintCooldownSecs != 60 {
		t.Fatalf("expected default FingerprintCooldownSecs 60, got %d", cfg.FingerprintCooldownSecs)
	}
	if cfg.MaxFingerprints != 50 {
		t.Fatalf("expected default MaxFingerprints 50, got %d", cfg.MaxFingerprints)
	}
	if cfg.MaxGroups != 2000 {
		t.Fatalf("expected default MaxGroups 2000, got %d", cfg.MaxGroups)
	}
	if cfg.TrendWindowSecs != 300 {
		t.Fatalf("expected default TrendWindowSecs 300, got %d", cfg.TrendWindowSecs)
	}

	// Custom config should not be overwritten
	cfg2 := Config{BufferSize: 100, AnomalyThreshold: 5.0}
	applyDefaults(&cfg2)
	if cfg2.BufferSize != 100 {
		t.Fatalf("expected BufferSize 100, got %d", cfg2.BufferSize)
	}
	if cfg2.AnomalyThreshold != 5.0 {
		t.Fatalf("expected AnomalyThreshold 5.0, got %f", cfg2.AnomalyThreshold)
	}
}

func TestConcurrency(t *testing.T) {
	e := NewEngine(Config{BufferSize: 10000})
	var wg sync.WaitGroup
	n := 100

	// Writers
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				if j%3 == 0 {
					e.Log(Error, "error from goroutine")
				} else if j%3 == 1 {
					e.Log(Warn, "warn from goroutine")
				} else {
					e.Log(Info, "info from goroutine")
				}
			}
		}(i)
	}

	// Readers
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				_ = e.Health()
				_ = e.Total()
				_ = e.ErrorCount()
				_ = e.Search("error", 3600)
				_ = e.IsAnomaly()
			}
		}()
	}

	// Audit readers
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				_ = e.Audit()
			}
		}()
	}

	wg.Wait()

	if e.Total() != n*100 {
		t.Fatalf("expected %d total, got %d", n*100, e.Total())
	}
}

func TestLevelStr(t *testing.T) {
	cases := []struct {
		level int
		want  string
	}{
		{Debug, "DEBUG"},
		{Info, "INFO"},
		{Warn, "WARN"},
		{Error, "ERROR"},
		{Fatal, "FATAL"},
		{99, "?"},
	}
	for _, c := range cases {
		if got := LevelStr(c.level); got != c.want {
			t.Errorf("LevelStr(%d) = %q, want %q", c.level, got, c.want)
		}
	}
}

func TestRingBuffer(t *testing.T) {
	r := newRing(3)
	now := time.Now()
	r.push(Entry{Message: "a", Timestamp: now})
	r.push(Entry{Message: "b", Timestamp: now.Add(time.Second)})
	r.push(Entry{Message: "c", Timestamp: now.Add(2 * time.Second)})
	r.push(Entry{Message: "d", Timestamp: now.Add(3 * time.Second)})

	if r.count() != 3 {
		t.Fatalf("expected count 3, got %d", r.count())
	}

	var msgs []string
	r.each(func(e Entry) { msgs = append(msgs, e.Message) })
	if len(msgs) != 3 || msgs[0] != "b" || msgs[1] != "c" || msgs[2] != "d" {
		t.Fatalf("expected [b c d], got %v", msgs)
	}
}

func TestModuleLevelAPI(t *testing.T) {
	ResetDefault()
	Log(Info, "hello")
	Log(Error, "boom")

	if Health() > 100 || Health() < 0 {
		t.Fatalf("health out of range: %d", Health())
	}

	r := Audit()
	if r.Total != 2 {
		t.Fatalf("expected 2 total, got %d", r.Total)
	}

	results := Search("boom", 3600)
	if len(results) != 1 {
		t.Fatalf("expected 1 search result, got %d", len(results))
	}
}

func TestReset(t *testing.T) {
	e := NewEngine(Config{BufferSize: 1000})
	e.Log(Error, "fail")
	e.Log(Info, "ok")
	e.Reset()

	if e.Total() != 0 {
		t.Fatalf("expected 0 after reset, got %d", e.Total())
	}
	if e.ErrorCount() != 0 {
		t.Fatalf("expected 0 errors after reset, got %d", e.ErrorCount())
	}
}

func TestTimeSeries(t *testing.T) {
	e := NewEngine(Config{BufferSize: 1000})
	for i := 0; i < 10; i++ {
		e.Log(Info, "tick")
	}
	for i := 0; i < 5; i++ {
		e.Log(Error, "fail")
	}

	ts := e.TimeSeries(60, 3600)
	if len(ts) == 0 {
		t.Fatalf("expected at least 1 time point")
	}
	total := 0
	for _, tp := range ts {
		total += tp.Total
	}
	if total != 15 {
		t.Fatalf("expected total 15 across buckets, got %d", total)
	}
}

func TestLoadInvalidFile(t *testing.T) {
	tmp := t.TempDir()
	path := tmp + "/bad.dat"

	// Write invalid header
	os.WriteFile(path, []byte("garbage\n"), 0644)

	e := NewEngine(Config{BufferSize: 1000})
	err := e.Load(path)
	if err == nil {
		t.Fatal("expected error for invalid header")
	}
}

func TestLoadNonexistentFile(t *testing.T) {
	e := NewEngine(Config{BufferSize: 1000})
	err := e.Load("/nonexistent/path/file.dat")
	if err == nil {
		t.Fatal("expected error for nonexistent file")
	}
}

func TestTimeSeriesZeroWindow(t *testing.T) {
	e := NewEngine(Config{BufferSize: 1000})
	e.Log(Info, "x")
	ts := e.TimeSeries(0, 600)
	if ts == nil {
		ts = []TimePoint{}
	}
	// just verify no panic
}

func TestTimeSeriesZeroSpan(t *testing.T) {
	e := NewEngine(Config{BufferSize: 1000})
	e.Log(Info, "x")
	ts := e.TimeSeries(60, 0)
	if ts != nil {
		t.Fatalf("expected nil for zero span, got %d points", len(ts))
	}
}
