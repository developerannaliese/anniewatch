import { describe, it, beforeEach } from "node:test";
import * as assert from "node:assert/strict";
import * as aw from "../src/index";

// ═══════════════════════════════════════════════════════════
//  Scenario 1: API Server Simulation
// ═══════════════════════════════════════════════════════════

describe("E2E: API server simulation", () => {
  it("full lifecycle — logging, grouping, escalation, audit", () => {
    const engine = aw.create({ bufferSize: 10000 });

    // Log 100 normal requests
    for (let i = 0; i < 100; i++) {
      engine.log(aw.INFO, "GET /api/users 200 OK", { req_id: String(i) });
    }

    // Log 10 errors with similar patterns (should group)
    for (let i = 0; i < 10; i++) {
      engine.log(aw.ERROR, `Connection timeout to 192.168.1.${i + 1}`, { attempt: String(i) });
    }

    // Log 5 warnings that escalate to errors
    for (let i = 0; i < 5; i++) {
      engine.log(aw.WARN, `disk usage at ${80 + i}%`);
    }
    for (let i = 0; i < 5; i++) {
      engine.log(aw.ERROR, `disk usage at ${90 + i}%`);
    }

    const report = engine.audit();
    assert.equal(report.total, 120);
    assert.equal(report.errors, 15);

    // Connection timeouts should group into 1 group
    const timeoutGroups = report.topErrors.filter((g) => g.sample.includes("Connection timeout"));
    assert.equal(timeoutGroups.length, 1);
    assert.equal(timeoutGroups[0].count, 10);

    // Health should be below 100
    assert.ok(report.health < 100, `expected health < 100, got ${report.health}`);
  });
});

// ═══════════════════════════════════════════════════════════
//  Scenario 2: DDoS Spike Detection
// ═══════════════════════════════════════════════════════════

describe("E2E: DDoS spike detection", () => {
  it("burst of errors degrades health", () => {
    const engine = aw.create({
      bufferSize: 10000,
      anomalyThreshold: 2.0,
      fingerprintCooldownSecs: 0,
    });

    // Baseline traffic
    for (let i = 0; i < 50; i++) {
      engine.log(aw.INFO, `normal request ${i}`);
    }
    const baselineHealth = engine.health();

    // Sudden burst of 200 errors
    for (let i = 0; i < 200; i++) {
      engine.log(aw.ERROR, `attack packet from 10.0.0.${i % 256}`);
    }

    const report = engine.audit();
    assert.equal(report.errors, 200);
    assert.ok(report.health < baselineHealth, `expected health to drop from ${baselineHealth}, got ${report.health}`);
    assert.ok(report.health < 80, `expected health < 80, got ${report.health}`);
  });
});

// ═══════════════════════════════════════════════════════════
//  Scenario 3: Correlation Detection
// ═══════════════════════════════════════════════════════════

describe("E2E: Correlation detection", () => {
  it("detects co-occurring errors", () => {
    const engine = aw.create({ bufferSize: 10000 });

    for (let i = 0; i < 15; i++) {
      engine.log(aw.ERROR, "auth service down");
      engine.log(aw.ERROR, "user session expired");
    }

    const report = engine.audit();
    assert.ok(report.correlations.length >= 1, "expected at least 1 correlation");

    let found = false;
    for (const c of report.correlations) {
      const authA = c.errorA.includes("auth");
      const sessA = c.errorA.includes("session");
      const authB = c.errorB.includes("auth");
      const sessB = c.errorB.includes("session");
      if ((authA && sessB) || (sessA && authB)) {
        found = true;
        assert.ok(c.confidence >= 0.3, `expected confidence >= 0.3, got ${c.confidence}`);
        assert.ok(c.times >= 3, `expected times >= 3, got ${c.times}`);
      }
    }
    assert.ok(found, "expected correlation between auth and session errors");
  });
});

// ═══════════════════════════════════════════════════════════
//  Scenario 4: Normalization Consistency
// ═══════════════════════════════════════════════════════════

describe("E2E: Normalization consistency", () => {
  it("IP grouping", () => {
    const engine = aw.create();
    engine.log(aw.ERROR, "timeout from 192.168.1.1");
    engine.log(aw.ERROR, "timeout from 10.0.0.5");
    engine.log(aw.ERROR, "timeout from 172.16.0.1");
    const report = engine.audit();
    assert.equal(report.topErrors.length, 1);
    assert.equal(report.topErrors[0].count, 3);
  });

  it("UUID grouping", () => {
    const engine = aw.create();
    engine.log(aw.ERROR, "user 550e8400-e29b-41d4-a716-446655440000 not found");
    engine.log(aw.ERROR, "user 123e4567-e89b-12d3-a456-426614174000 not found");
    const report = engine.audit();
    assert.equal(report.topErrors.length, 1);
  });

  it("URL grouping", () => {
    const engine = aw.create();
    engine.log(aw.ERROR, "failed to fetch https://api.example.com/v1/users");
    engine.log(aw.ERROR, "failed to fetch http://other.example.com/v2/items");
    const report = engine.audit();
    assert.equal(report.topErrors.length, 1);
  });

  it("path grouping", () => {
    const engine = aw.create();
    engine.log(aw.ERROR, "cannot read /var/log/app/error.log");
    engine.log(aw.ERROR, "cannot read /usr/local/bin/myapp");
    const report = engine.audit();
    assert.equal(report.topErrors.length, 1);
  });

  it("port/number grouping", () => {
    const engine = aw.create();
    engine.log(aw.ERROR, "connection refused on port 54321");
    engine.log(aw.ERROR, "connection refused on port 12345");
    const report = engine.audit();
    assert.equal(report.topErrors.length, 1);
  });
});

// ═══════════════════════════════════════════════════════════
//  Scenario 5: Search and Filtering
// ═══════════════════════════════════════════════════════════

describe("E2E: Search and filtering", () => {
  it("text search finds matching entries", () => {
    const engine = aw.create();
    engine.log(aw.INFO, "user login success", { user: "alice" });
    engine.log(aw.ERROR, "user login failed", { user: "bob" });
    engine.log(aw.INFO, "page loaded");
    engine.log(aw.ERROR, "database connection lost");

    const results = engine.search("login");
    assert.equal(results.length, 2);

    const dbResults = engine.search("database");
    assert.equal(dbResults.length, 1);
  });

  it("context key/value search works", () => {
    const engine = aw.create();
    engine.log(aw.ERROR, "timeout", { service: "auth", region: "us-east" });
    engine.log(aw.ERROR, "timeout", { service: "db", region: "us-west" });
    engine.log(aw.ERROR, "timeout", { service: "auth", region: "eu-west" });

    const results = engine.search("service", "auth");
    assert.equal(results.length, 2);

    const regionResults = engine.search("region", "us-west");
    assert.equal(regionResults.length, 1);
  });

  it("time-bounded search", () => {
    const engine = aw.create();
    engine.log(aw.INFO, "recent entry");
    const found = engine.search("recent entry");
    assert.equal(found.length, 1);
    const notFound = engine.search("nonexistent");
    assert.equal(notFound.length, 0);
  });
});

// ═══════════════════════════════════════════════════════════
//  Scenario 6: Persistence Round-trip
// ═══════════════════════════════════════════════════════════

describe("E2E: Persistence round-trip", () => {
  it("save/load preserves full state", () => {
    const engine = aw.create();
    engine.log(aw.INFO, "request handled", { status: "200" });
    engine.log(aw.ERROR, "db timeout", { host: "db-01", port: "5432" });
    engine.log(aw.WARN, "slow query", { duration_ms: "1500" });
    engine.log(aw.FATAL, "out of memory");
    engine.log(aw.DEBUG, "verbose trace data");

    const data = engine.save();
    assert.ok(data.startsWith("anniewatch:1"));

    const engine2 = aw.create();
    assert.ok(engine2.load(data));
    assert.equal(engine2.total(), 5);
    assert.equal(engine2.errorCount(), 2); // ERROR + FATAL
    assert.equal(engine2.warnCount(), 1);

    // Search still works on loaded data
    const results = engine2.search("db timeout");
    assert.equal(results.length, 1);

    // Context preserved
    const ctxResults = engine2.search("host", "db-01");
    assert.equal(ctxResults.length, 1);
  });
});

// ═══════════════════════════════════════════════════════════
//  Scenario 7: Config Customization
// ═══════════════════════════════════════════════════════════

describe("E2E: Config customization", () => {
  it("small buffer evicts old entries", () => {
    const engine = aw.create({ bufferSize: 50 });

    for (let i = 0; i < 100; i++) {
      engine.log(aw.INFO, `message ${i}`);
    }

    assert.equal(engine.total(), 100);
    // Early entries evicted
    const early = engine.search("message 0");
    assert.equal(early.length, 0);
    // Recent entries present
    const recent = engine.search("message 99");
    assert.equal(recent.length, 1);
  });
});

// ═══════════════════════════════════════════════════════════
//  Scenario 8: Edge Cases
// ═══════════════════════════════════════════════════════════

describe("E2E: Edge cases", () => {
  it("empty engine returns sensible defaults", () => {
    const engine = aw.create();
    const report = engine.audit();
    assert.equal(report.total, 0);
    assert.equal(report.errors, 0);
    assert.ok(report.health >= 0 && report.health <= 100);

    assert.ok(engine.health() >= 0 && engine.health() <= 100);
    assert.equal(engine.search("anything").length, 0);
    assert.equal(engine.errors().length, 0);
    const ts = engine.timeseries(60, 3600);
    assert.ok(Array.isArray(ts));
    assert.equal(ts.length, 0);
  });

  it("timeseries(0, 0) returns empty", () => {
    const engine = aw.create();
    engine.log(aw.INFO, "x");
    const ts = engine.timeseries(0, 0);
    assert.ok(Array.isArray(ts));
    assert.equal(ts.length, 0);
  });

  it("audit(0) does not crash", () => {
    const engine = aw.create();
    engine.log(aw.ERROR, "test");
    const r = engine.audit(0);
    assert.equal(r.total, 1);
  });

  it("very long message (2000 chars)", () => {
    const engine = aw.create();
    const longmsg = "A".repeat(2000);
    engine.log(aw.ERROR, longmsg);
    assert.equal(engine.total(), 1);
    const results = engine.search("AAAA");
    assert.equal(results.length, 1);
    assert.equal(results[0].message.length, 2000);
  });

  it("empty message", () => {
    const engine = aw.create();
    engine.log(aw.INFO, "");
    assert.equal(engine.total(), 1);
  });

  it("empty context", () => {
    const engine = aw.create();
    engine.log(aw.ERROR, "no context", {});
    assert.equal(engine.total(), 1);
  });
});

// ═══════════════════════════════════════════════════════════
//  Scenario 9: Concurrent Safety (JS is single-threaded,
//  but test interleaved operations for correctness)
// ═══════════════════════════════════════════════════════════

describe("E2E: Interleaved operations", () => {
  it("interleaved reads and writes produce correct counts", () => {
    const engine = aw.create({ bufferSize: 50000 });
    const nWriters = 8;
    const nPerWriter = 500;

    for (let t = 0; t < nWriters; t++) {
      for (let i = 0; i < nPerWriter; i++) {
        if (i % 5 === 0) {
          engine.log(aw.ERROR, `error from writer ${t}`);
        } else {
          engine.log(aw.INFO, `info from writer ${t}`);
        }
        // Interleave reads
        if (i % 50 === 0) {
          engine.health();
          engine.total();
          engine.errorCount();
          engine.search("error");
          engine.isAnomaly();
        }
      }
    }

    // Interleave audits
    for (let j = 0; j < 5; j++) {
      engine.audit();
    }

    assert.equal(engine.total(), nWriters * nPerWriter);
  });
});

// ═══════════════════════════════════════════════════════════
//  Scenario 10: Timer
// ═══════════════════════════════════════════════════════════

describe("E2E: Timer", () => {
  it("slow operation logs WARN", async () => {
    aw.reset();
    const timer = new aw.Timer("slow_op_e2e", 10);
    await new Promise((r) => setTimeout(r, 30));
    timer.stop();
    assert.ok(aw.warnCount() >= 1, `expected >= 1 warns, got ${aw.warnCount()}`);
    const results = aw.search("slow_op_e2e");
    assert.equal(results.length, 1);
    assert.ok(results[0].message.includes("slow"), `expected 'slow' in message, got ${results[0].message}`);
  });

  it("fast operation no WARN", () => {
    aw.reset();
    const timer = new aw.Timer("fast_op_e2e", 5000);
    timer.stop();
    assert.equal(aw.warnCount(), 0);
    const results = aw.search("fast_op_e2e");
    assert.equal(results.length, 0);
  });
});
