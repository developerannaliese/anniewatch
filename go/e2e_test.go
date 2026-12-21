package anniewatch

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// ═══════════════════════════════════════════════════════════
//  Scenario 1: API Server Simulation
// ═══════════════════════════════════════════════════════════

func TestE2EApiServerSimulation(t *testing.T) {
	e := NewEngine(Config{BufferSize: 10000})

	// Log 100 normal requests
	for i := 0; i < 100; i++ {
		e.Log(Info, "GET /api/users 200 OK", Context{"req_id": fmt.Sprintf("%d", i)})
	}

	// Log 10 errors with similar patterns (should group)
	for i := 0; i < 10; i++ {
		e.Log(Error, fmt.Sprintf("Connection timeout to 192.168.1.%d", i+1),
			Context{"attempt": fmt.Sprintf("%d", i)})
	}

	// Log 5 warnings that escalate to errors
	for i := 0; i < 5; i++ {
		e.Log(Warn, fmt.Sprintf("disk usage at %d%%", 80+i))
	}
	for i := 0; i < 5; i++ {
		e.Log(Error, fmt.Sprintf("disk usage at %d%%", 90+i))
	}

	report := e.AuditN(10)
	if report.Total != 120 {
		t.Fatalf("expected total 120, got %d", report.Total)
	}
	if report.Errors != 15 {
		t.Fatalf("expected 15 errors, got %d", report.Errors)
	}

	// Connection timeouts should group into 1 group
	foundTimeout := false
	for _, g := range report.TopErrors {
		if strings.Contains(g.Sample, "Connection timeout") {
			if g.Count != 10 {
				t.Fatalf("expected 10 timeout errors grouped, got %d", g.Count)
			}
			foundTimeout = true
		}
	}
	if !foundTimeout {
		t.Fatal("expected to find a timeout error group")
	}

	// Health should be below 100
	if report.Health >= 100 {
		t.Fatalf("expected health < 100, got %d", report.Health)
	}
}

// ═══════════════════════════════════════════════════════════
//  Scenario 2: DDoS Spike Detection
// ═══════════════════════════════════════════════════════════

func TestE2EDDosSpikeDetection(t *testing.T) {
	e := NewEngine(Config{
		BufferSize:              10000,
		AnomalyThreshold:        2.0,
		FingerprintCooldownSecs: 1,
	})

	// Baseline traffic
	for i := 0; i < 50; i++ {
		e.Log(Info, fmt.Sprintf("normal request %d", i))
	}
	baselineHealth := e.Health()

	// Sudden burst of 200 errors
	for i := 0; i < 200; i++ {
		e.Log(Error, fmt.Sprintf("attack packet from 10.0.0.%d", i%256))
	}

	report := e.AuditN(10)
	if report.Errors != 200 {
		t.Fatalf("expected 200 errors, got %d", report.Errors)
	}
	if report.Health >= baselineHealth {
		t.Fatalf("expected health to drop from %d, got %d", baselineHealth, report.Health)
	}
	if report.Health >= 80 {
		t.Fatalf("expected health < 80, got %d", report.Health)
	}
}

// ═══════════════════════════════════════════════════════════
//  Scenario 3: Correlation Detection
// ═══════════════════════════════════════════════════════════

func TestE2ECorrelationDetection(t *testing.T) {
	e := NewEngine(Config{BufferSize: 10000})

	// Repeatedly log two errors in sequence
	for i := 0; i < 15; i++ {
		e.Log(Error, "auth service down")
		e.Log(Error, "user session expired")
	}

	report := e.AuditN(10)
	if len(report.Correlations) < 1 {
		t.Fatal("expected at least 1 correlation")
	}

	found := false
	for _, c := range report.Correlations {
		authA := strings.Contains(c.ErrorA, "auth")
		sessA := strings.Contains(c.ErrorA, "session")
		authB := strings.Contains(c.ErrorB, "auth")
		sessB := strings.Contains(c.ErrorB, "session")
		if (authA && sessB) || (sessA && authB) {
			found = true
			if c.Confidence < 0.3 {
				t.Fatalf("expected confidence >= 0.3, got %f", c.Confidence)
			}
			if c.Times < 3 {
				t.Fatalf("expected times >= 3, got %d", c.Times)
			}
		}
	}
	if !found {
		t.Fatal("expected correlation between auth and session errors")
	}
}

// ═══════════════════════════════════════════════════════════
//  Scenario 4: Normalization Consistency
// ═══════════════════════════════════════════════════════════

func TestE2ENormalizationIP(t *testing.T) {
	e := NewEngine(Config{BufferSize: 1000})
	e.Log(Error, "timeout from 192.168.1.1")
	e.Log(Error, "timeout from 10.0.0.5")
	e.Log(Error, "timeout from 172.16.0.1")
	report := e.AuditN(10)
	if len(report.TopErrors) != 1 {
		t.Fatalf("expected 1 group, got %d", len(report.TopErrors))
	}
	if report.TopErrors[0].Count != 3 {
		t.Fatalf("expected count 3, got %d", report.TopErrors[0].Count)
	}
}

func TestE2ENormalizationUUID(t *testing.T) {
	e := NewEngine(Config{BufferSize: 1000})
	e.Log(Error, "user 550e8400-e29b-41d4-a716-446655440000 not found")
	e.Log(Error, "user 123e4567-e89b-12d3-a456-426614174000 not found")
	report := e.AuditN(10)
	if len(report.TopErrors) != 1 {
		t.Fatalf("expected 1 group, got %d", len(report.TopErrors))
	}
}

func TestE2ENormalizationURL(t *testing.T) {
	e := NewEngine(Config{BufferSize: 1000})
	e.Log(Error, "failed to fetch https://api.example.com/v1/users")
	e.Log(Error, "failed to fetch http://other.example.com/v2/items")
	report := e.AuditN(10)
	if len(report.TopErrors) != 1 {
		t.Fatalf("expected 1 group, got %d", len(report.TopErrors))
	}
}

func TestE2ENormalizationPath(t *testing.T) {
	e := NewEngine(Config{BufferSize: 1000})
	e.Log(Error, "cannot read /var/log/app/error.log")
	e.Log(Error, "cannot read /usr/local/bin/myapp")
	report := e.AuditN(10)
	if len(report.TopErrors) != 1 {
		t.Fatalf("expected 1 group, got %d", len(report.TopErrors))
	}
}

func TestE2ENormalizationPort(t *testing.T) {
	e := NewEngine(Config{BufferSize: 1000})
	e.Log(Error, "connection refused on port 54321")
	e.Log(Error, "connection refused on port 12345")
	report := e.AuditN(10)
	if len(report.TopErrors) != 1 {
		t.Fatalf("expected 1 group, got %d", len(report.TopErrors))
	}
}

// ═══════════════════════════════════════════════════════════
//  Scenario 5: Search and Filtering
// ═══════════════════════════════════════════════════════════

func TestE2ESearchByText(t *testing.T) {
	e := NewEngine(Config{BufferSize: 1000})
	e.Log(Info, "user login success", Context{"user": "alice"})
	e.Log(Error, "user login failed", Context{"user": "bob"})
	e.Log(Info, "page loaded")
	e.Log(Error, "database connection lost")

	results := e.Search("login", 3600)
	if len(results) != 2 {
		t.Fatalf("expected 2 login results, got %d", len(results))
	}

	dbResults := e.Search("database", 3600)
	if len(dbResults) != 1 {
		t.Fatalf("expected 1 database result, got %d", len(dbResults))
	}
}

func TestE2ESearchByContext(t *testing.T) {
	e := NewEngine(Config{BufferSize: 1000})
	e.Log(Error, "timeout", Context{"service": "auth", "region": "us-east"})
	e.Log(Error, "timeout", Context{"service": "db", "region": "us-west"})
	e.Log(Error, "timeout", Context{"service": "auth", "region": "eu-west"})

	results := e.SearchContext("service", "auth", 3600)
	if len(results) != 2 {
		t.Fatalf("expected 2 auth results, got %d", len(results))
	}

	regionResults := e.SearchContext("region", "us-west", 3600)
	if len(regionResults) != 1 {
		t.Fatalf("expected 1 us-west result, got %d", len(regionResults))
	}
}

func TestE2ETimeBoundedSearch(t *testing.T) {
	e := NewEngine(Config{BufferSize: 1000})
	e.Log(Info, "recent entry")
	found := e.Search("recent entry", 10)
	if len(found) != 1 {
		t.Fatalf("expected 1 recent result, got %d", len(found))
	}
	notFound := e.Search("nonexistent", 3600)
	if len(notFound) != 0 {
		t.Fatalf("expected 0 results, got %d", len(notFound))
	}
}

// ═══════════════════════════════════════════════════════════
//  Scenario 6: Persistence Round-trip
// ═══════════════════════════════════════════════════════════

func TestE2EPersistenceRoundTrip(t *testing.T) {
	tmp := t.TempDir()
	path := tmp + "/e2e_persist.dat"

	e1 := NewEngine(Config{BufferSize: 1000})
	e1.Log(Info, "request handled", Context{"status": "200"})
	e1.Log(Error, "db timeout", Context{"host": "db-01", "port": "5432"})
	e1.Log(Warn, "slow query", Context{"duration_ms": "1500"})
	e1.Log(Fatal, "out of memory")
	e1.Log(Debug, "verbose trace data")

	if err := e1.Save(path); err != nil {
		t.Fatalf("Save error: %v", err)
	}

	e2 := NewEngine(Config{BufferSize: 1000})
	if err := e2.Load(path); err != nil {
		t.Fatalf("Load error: %v", err)
	}
	if e2.Total() != 5 {
		t.Fatalf("expected 5 total, got %d", e2.Total())
	}
	if e2.ErrorCount() != 2 { // ERROR + FATAL
		t.Fatalf("expected 2 errors, got %d", e2.ErrorCount())
	}
	if e2.WarnCount() != 1 {
		t.Fatalf("expected 1 warn, got %d", e2.WarnCount())
	}

	// Search still works on loaded data
	results := e2.Search("db timeout", 86400)
	if len(results) != 1 {
		t.Fatalf("expected 1 search result, got %d", len(results))
	}

	// Context preserved
	ctxResults := e2.SearchContext("host", "db-01", 86400)
	if len(ctxResults) != 1 {
		t.Fatalf("expected 1 context result, got %d", len(ctxResults))
	}
}

// ═══════════════════════════════════════════════════════════
//  Scenario 7: Config Customization
// ═══════════════════════════════════════════════════════════

func TestE2EConfigCustomization(t *testing.T) {
	e := NewEngine(Config{BufferSize: 50})

	for i := 0; i < 100; i++ {
		e.Log(Info, fmt.Sprintf("message %d", i))
	}

	// Total counts all, but buffer only holds 50
	if e.Total() != 100 {
		t.Fatalf("expected 100 total, got %d", e.Total())
	}
	// Early entries should be evicted
	early := e.Search("message 0", 3600)
	if len(early) != 0 {
		t.Fatalf("expected 0 early results (evicted), got %d", len(early))
	}
	// Recent entries should be present
	recent := e.Search("message 99", 3600)
	if len(recent) != 1 {
		t.Fatalf("expected 1 recent result, got %d", len(recent))
	}
}

// ═══════════════════════════════════════════════════════════
//  Scenario 8: Edge Cases
// ═══════════════════════════════════════════════════════════

func TestE2EEdgeCaseEmptyEngine(t *testing.T) {
	e := NewEngine(Config{BufferSize: 1000})

	report := e.AuditN(10)
	if report.Total != 0 {
		t.Fatalf("expected 0 total, got %d", report.Total)
	}
	if report.Errors != 0 {
		t.Fatalf("expected 0 errors, got %d", report.Errors)
	}
	if report.Health < 0 || report.Health > 100 {
		t.Fatalf("health out of range: %d", report.Health)
	}

	h := e.Health()
	if h < 0 || h > 100 {
		t.Fatalf("health out of range: %d", h)
	}

	results := e.Search("anything", 3600)
	if len(results) != 0 {
		t.Fatalf("expected 0 results, got %d", len(results))
	}

	errors := e.Errors(600)
	if len(errors) != 0 {
		t.Fatalf("expected 0 errors, got %d", len(errors))
	}

	ts := e.TimeSeries(60, 3600)
	if ts != nil && len(ts) != 0 {
		t.Fatalf("expected empty timeseries, got %d points", len(ts))
	}
}

func TestE2EEdgeCaseTimeseriesZero(t *testing.T) {
	e := NewEngine(Config{BufferSize: 1000})
	e.Log(Info, "x")
	ts := e.TimeSeries(0, 0)
	// just verify no panic
	_ = ts
}

func TestE2EEdgeCaseAuditZero(t *testing.T) {
	e := NewEngine(Config{BufferSize: 1000})
	e.Log(Error, "test")
	r := e.AuditN(0)
	if r.Total != 1 {
		t.Fatalf("expected 1 total, got %d", r.Total)
	}
}

func TestE2EEdgeCaseVeryLongMessage(t *testing.T) {
	e := NewEngine(Config{BufferSize: 1000})
	longmsg := strings.Repeat("A", 2000)
	e.Log(Error, longmsg)
	if e.Total() != 1 {
		t.Fatalf("expected 1 total, got %d", e.Total())
	}
	results := e.Search("AAAA", 3600)
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if len(results[0].Message) != 2000 {
		t.Fatalf("expected message length 2000, got %d", len(results[0].Message))
	}
}

func TestE2EEdgeCaseEmptyMessage(t *testing.T) {
	e := NewEngine(Config{BufferSize: 1000})
	e.Log(Info, "")
	if e.Total() != 1 {
		t.Fatalf("expected 1 total, got %d", e.Total())
	}
}

func TestE2EEdgeCaseEmptyContext(t *testing.T) {
	e := NewEngine(Config{BufferSize: 1000})
	e.Log(Error, "no context")
	if e.Total() != 1 {
		t.Fatalf("expected 1 total, got %d", e.Total())
	}
}

// ═══════════════════════════════════════════════════════════
//  Scenario 9: Concurrent Safety
// ═══════════════════════════════════════════════════════════

func TestE2EConcurrentSafety(t *testing.T) {
	e := NewEngine(Config{BufferSize: 50000})
	var wg sync.WaitGroup
	nWriters := 8
	nPerWriter := 500

	// Writers
	for i := 0; i < nWriters; i++ {
		wg.Add(1)
		go func(tid int) {
			defer wg.Done()
			for j := 0; j < nPerWriter; j++ {
				if j%5 == 0 {
					e.Log(Error, fmt.Sprintf("error from goroutine %d", tid))
				} else {
					e.Log(Info, fmt.Sprintf("info from goroutine %d", tid))
				}
			}
		}(i)
	}

	// Readers
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				_ = e.Health()
				_ = e.Total()
				_ = e.ErrorCount()
				_ = e.Search("error", 3600)
				_ = e.IsAnomaly()
			}
		}()
	}

	// Audit readers
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 20; j++ {
			_ = e.AuditN(10)
		}
	}()

	wg.Wait()

	expected := nWriters * nPerWriter
	if e.Total() != expected {
		t.Fatalf("expected %d total, got %d", expected, e.Total())
	}
}

// ═══════════════════════════════════════════════════════════
//  Scenario 10: Timer
// ═══════════════════════════════════════════════════════════

func TestE2ETimerSlowOperation(t *testing.T) {
	e := NewEngine(Config{BufferSize: 1000})
	timer := NewTimerFor(e, "slow_op", 10)
	time.Sleep(30 * time.Millisecond)
	ms := timer.Stop()
	if ms < 10 {
		t.Fatalf("expected >= 10ms, got %d", ms)
	}
	if e.WarnCount() < 1 {
		t.Fatalf("expected warn from slow timer, got %d warns", e.WarnCount())
	}
	results := e.Search("slow_op", 3600)
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if !strings.Contains(results[0].Message, "slow") {
		t.Fatalf("expected 'slow' in message, got %q", results[0].Message)
	}
}

func TestE2ETimerFastOperation(t *testing.T) {
	e := NewEngine(Config{BufferSize: 1000})
	timer := NewTimerFor(e, "fast_op", 5000)
	timer.Stop()
	if e.WarnCount() != 0 {
		t.Fatalf("expected 0 warns for fast timer, got %d", e.WarnCount())
	}
	results := e.Search("fast_op", 3600)
	if len(results) != 0 {
		t.Fatalf("expected 0 results for fast op, got %d", len(results))
	}
}
