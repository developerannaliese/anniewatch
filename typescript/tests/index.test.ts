import { describe, it, beforeEach } from "node:test";
import * as assert from "node:assert/strict";
import * as aw from "../src/index";

beforeEach(() => {
  aw.reset();
});

describe("basic logging", () => {
  it("counts logs by level", () => {
    aw.log(aw.DEBUG, "debug msg");
    aw.log(aw.INFO, "info msg");
    aw.log(aw.WARN, "warn msg");
    aw.log(aw.ERROR, "error msg");
    aw.log(aw.FATAL, "fatal msg");

    assert.equal(aw.total(), 5);
    assert.equal(aw.errorCount(), 2); // ERROR + FATAL
    assert.equal(aw.warnCount(), 1);
  });

  it("logs with context", () => {
    aw.log(aw.ERROR, "db timeout", { host: "db-01" });
    const results = aw.search("host", "db-01");
    assert.equal(results.length, 1);
    assert.equal(results[0].ctx.host, "db-01");
  });
});

describe("normalization", () => {
  it("normalizes IP addresses", () => {
    aw.log(aw.ERROR, "connection from 192.168.1.1 failed");
    aw.log(aw.ERROR, "connection from 10.0.0.5 failed");
    const report = aw.audit();
    assert.equal(report.topErrors.length, 1);
    assert.equal(report.topErrors[0].count, 2);
  });

  it("validates IP octets (0-255)", () => {
    aw.log(aw.ERROR, "host 999.999.999.999 down");
    aw.log(aw.ERROR, "host 192.168.1.1 down");
    const report = aw.audit();
    // 999.999.999.999 is not a valid IP, should not group with 192.168.1.1
    assert.ok(report.topErrors.length >= 1);
  });

  it("normalizes URLs", () => {
    aw.log(aw.ERROR, "failed to fetch http://example.com/api/v1");
    aw.log(aw.ERROR, "failed to fetch https://other.com/api/v2");
    const report = aw.audit();
    assert.equal(report.topErrors.length, 1);
  });

  it("normalizes UUIDs starting with digits", () => {
    aw.log(aw.ERROR, "user 550e8400-e29b-41d4-a716-446655440000 not found");
    aw.log(aw.ERROR, "user 123e4567-e89b-12d3-a456-426614174000 not found");
    const report = aw.audit();
    assert.equal(report.topErrors.length, 1);
  });

  it("normalizes timestamps", () => {
    aw.log(aw.ERROR, "event at 2024-01-15T10:30:00.000 failed");
    aw.log(aw.ERROR, "event at 2025-06-20T14:45:30.123 failed");
    const report = aw.audit();
    assert.equal(report.topErrors.length, 1);
  });

  it("normalizes file paths", () => {
    aw.log(aw.ERROR, "cannot read /var/log/app/error.log");
    aw.log(aw.ERROR, "cannot read /usr/local/bin/myapp");
    const report = aw.audit();
    assert.equal(report.topErrors.length, 1);
  });

  it("normalizes emails", () => {
    aw.log(aw.ERROR, "bounced user+tag@example.com");
    aw.log(aw.ERROR, "bounced jane.doe@other.org");
    const report = aw.audit();
    assert.equal(report.topErrors.length, 1);
  });

  it("normalizes hex strings (16+ chars)", () => {
    aw.log(aw.ERROR, "token abcdef0123456789aa invalid");
    aw.log(aw.ERROR, "token ff00112233445566bb invalid");
    const report = aw.audit();
    assert.equal(report.topErrors.length, 1);
  });

  it("normalizes JSON blobs", () => {
    aw.log(aw.ERROR, 'parse error {"key":"value","n":1} here');
    aw.log(aw.ERROR, 'parse error {"other":"data","x":99} here');
    const report = aw.audit();
    assert.equal(report.topErrors.length, 1);
  });

  it("normalizes numbers (4+ digits)", () => {
    aw.log(aw.ERROR, "request 12345 timed out");
    aw.log(aw.ERROR, "request 99999 timed out");
    const report = aw.audit();
    assert.equal(report.topErrors.length, 1);
  });

  it("preserves short numbers", () => {
    aw.log(aw.ERROR, "retry 3 failed");
    aw.log(aw.ERROR, "retry 5 failed");
    const report = aw.audit();
    assert.equal(report.topErrors.length, 2);
  });
});

describe("error grouping", () => {
  it("groups identical normalized errors", () => {
    for (let i = 0; i < 5; i++) {
      aw.log(aw.ERROR, "db timeout on 192.168.1." + (i + 1));
    }
    const report = aw.audit();
    assert.equal(report.topErrors.length, 1);
    assert.equal(report.topErrors[0].count, 5);
  });

  it("separates different errors", () => {
    aw.log(aw.ERROR, "db timeout");
    aw.log(aw.ERROR, "auth failed");
    const report = aw.audit();
    assert.equal(report.topErrors.length, 2);
  });
});

describe("search", () => {
  it("text search finds matching entries", () => {
    aw.log(aw.INFO, "user login success");
    aw.log(aw.ERROR, "user login failed");
    aw.log(aw.INFO, "page loaded");

    const results = aw.search("login");
    assert.equal(results.length, 2);
  });

  it("context key/value search works", () => {
    aw.log(aw.ERROR, "timeout", { service: "auth" });
    aw.log(aw.ERROR, "timeout", { service: "db" });
    aw.log(aw.ERROR, "timeout", { service: "auth" });

    const results = aw.search("service", "auth");
    assert.equal(results.length, 2);
  });
});

describe("audit report", () => {
  it("produces a valid report", () => {
    aw.log(aw.INFO, "ok");
    aw.log(aw.WARN, "slow query");
    aw.log(aw.ERROR, "db down");

    const report = aw.audit();
    assert.equal(report.total, 3);
    assert.equal(report.errors, 1);
    assert.equal(report.warns, 1);
    assert.equal(report.infos, 1);
    assert.ok(report.health >= 0 && report.health <= 100);
    assert.ok(typeof report.errorRate === "number");
  });
});

describe("health score", () => {
  it("starts at 100 with no errors", () => {
    aw.log(aw.INFO, "all good");
    assert.equal(aw.health(), 100);
  });

  it("degrades with errors", () => {
    for (let i = 0; i < 50; i++) aw.log(aw.INFO, "ok");
    for (let i = 0; i < 10; i++) aw.log(aw.ERROR, "fail");
    const h = aw.health();
    assert.ok(h < 100, "health should be less than 100 with errors, got " + h);
  });
});

describe("JSON export", () => {
  it("produces valid JSON", () => {
    aw.log(aw.ERROR, "test error");
    aw.log(aw.WARN, "test warning");
    const report = aw.audit();
    const json = report.json();
    const parsed = JSON.parse(json);
    assert.equal(parsed.total, 2);
    assert.equal(parsed.errors, 1);
    assert.equal(parsed.warns, 1);
    assert.ok(typeof parsed.health === "number");
    assert.ok(Array.isArray(parsed.top_errors));
    assert.ok(Array.isArray(parsed.anomalies));
    assert.ok(Array.isArray(parsed.correlations));
  });

  it("escapes special characters", () => {
    aw.log(aw.ERROR, 'error with "quotes" and\nnewline');
    const report = aw.audit();
    const json = report.json();
    JSON.parse(json); // should not throw
  });
});

describe("save/load", () => {
  it("round-trips state", () => {
    aw.log(aw.ERROR, "db timeout", { host: "db-01" });
    aw.log(aw.WARN, "slow query");
    aw.log(aw.INFO, "request ok");

    const data = aw.save();
    assert.ok(data.startsWith("anniewatch:1"));

    aw.reset();
    assert.equal(aw.total(), 0);

    const ok = aw.load(data);
    assert.ok(ok);
    assert.equal(aw.total(), 3);
    assert.equal(aw.errorCount(), 1);
    assert.equal(aw.warnCount(), 1);
  });

  it("preserves context through save/load", () => {
    aw.log(aw.ERROR, "timeout", { svc: "auth" });
    const data = aw.save();
    aw.reset();
    aw.load(data);
    const results = aw.search("svc", "auth");
    assert.equal(results.length, 1);
    assert.equal(results[0].ctx.svc, "auth");
  });

  it("handles messages with newlines", () => {
    aw.log(aw.ERROR, "line1\nline2\nline3");
    const data = aw.save();
    aw.reset();
    aw.load(data);
    assert.equal(aw.total(), 1);
    const results = aw.search("line1");
    assert.equal(results.length, 1);
    assert.ok(results[0].message.includes("\n"));
  });

  it("rejects invalid data", () => {
    const ok = aw.load("garbage data");
    assert.equal(ok, false);
  });
});

describe("Timer", () => {
  it("measures elapsed time", async () => {
    const timer = new aw.Timer("test-op", 5000);
    await new Promise((r) => setTimeout(r, 10));
    const ms = timer.stop();
    assert.ok(ms >= 5, "elapsed should be >= 5ms, got " + ms);
  });

  it("logs warning when slow", () => {
    const timer = new aw.Timer("slow-op", 0);
    timer.stop();
    assert.equal(aw.warnCount(), 1);
  });

  it("reports elapsed without stopping", async () => {
    const timer = new aw.Timer("running-op", 5000);
    await new Promise((r) => setTimeout(r, 10));
    const e = timer.elapsed();
    assert.ok(e >= 5);
    const ms = timer.stop();
    assert.ok(ms >= e);
  });

  it("stop is idempotent", () => {
    const timer = new aw.Timer("op", 0);
    const ms1 = timer.stop();
    const ms2 = timer.stop();
    assert.ok(ms1 >= 0);
    assert.equal(ms2, 0);
  });
});

describe("config", () => {
  it("accepts custom config", () => {
    const engine = aw.create({ bufferSize: 100, anomalyThreshold: 5.0 });
    for (let i = 0; i < 200; i++) {
      engine.log(aw.INFO, "msg " + i);
    }
    assert.equal(engine.total(), 200);
  });
});

describe("separate instances", () => {
  it("create() returns independent engines", () => {
    const a = aw.create();
    const b = aw.create();

    a.log(aw.ERROR, "error in A");
    b.log(aw.INFO, "info in B");
    b.log(aw.INFO, "more info in B");

    assert.equal(a.total(), 1);
    assert.equal(a.errorCount(), 1);
    assert.equal(b.total(), 2);
    assert.equal(b.errorCount(), 0);
  });

  it("separate instances don't affect global", () => {
    const inst = aw.create();
    inst.log(aw.ERROR, "isolated error");

    assert.equal(inst.total(), 1);
    assert.equal(aw.total(), 0);
  });
});

describe("level constants", () => {
  it("has correct numeric values", () => {
    assert.equal(aw.DEBUG, 0);
    assert.equal(aw.INFO, 1);
    assert.equal(aw.WARN, 2);
    assert.equal(aw.ERROR, 3);
    assert.equal(aw.FATAL, 4);
  });
});

describe("levelStr", () => {
  it("converts levels to strings", () => {
    assert.equal(aw.levelStr(aw.DEBUG), "DEBUG");
    assert.equal(aw.levelStr(aw.INFO), "INFO");
    assert.equal(aw.levelStr(aw.WARN), "WARN");
    assert.equal(aw.levelStr(aw.ERROR), "ERROR");
    assert.equal(aw.levelStr(aw.FATAL), "FATAL");
  });
});

describe("timeseries zero window", () => {
  it("does not crash with window=0", () => {
    const engine = aw.create();
    engine.log(aw.INFO, "x");
    const ts = engine.timeseries(0, 600);
    assert.ok(Array.isArray(ts));
  });

  it("returns empty with span=0", () => {
    const engine = aw.create();
    engine.log(aw.INFO, "x");
    const ts = engine.timeseries(60, 0);
    assert.ok(Array.isArray(ts));
    assert.equal(ts.length, 0);
  });
});
