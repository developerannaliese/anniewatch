"""End-to-end tests for anniewatch — comprehensive lifecycle scenarios."""

import os
import tempfile
import threading
import time

import pytest

import anniewatch as aw
from anniewatch.core import normalize, Engine, Config, Timer


# ═══════════════════════════════════════════════════════════
#  Scenario 1: API Server Simulation
# ═══════════════════════════════════════════════════════════


class TestE2EApiServerSimulation:
    def test_full_lifecycle(self):
        engine = Engine()

        # Log 100 normal requests
        for i in range(100):
            engine.log(aw.INFO, "GET /api/users 200 OK", {"req_id": str(i)})

        # Log 10 errors with similar patterns (should group by normalized signature)
        for i in range(10):
            engine.log(aw.ERROR, "Connection timeout to 192.168.1.%d" % (i + 1),
                        {"attempt": str(i)})

        # Log 5 warnings that escalate to errors
        for i in range(5):
            engine.log(aw.WARN, "disk usage at %d%%" % (80 + i))
        for i in range(5):
            engine.log(aw.ERROR, "disk usage at %d%%" % (90 + i))

        report = engine.audit()
        assert report.total == 120
        assert report.errors == 15  # 10 connection + 5 disk

        # Connection timeouts should group into 1 group
        timeout_groups = [g for g in report.top_errors if "Connection timeout" in g.sample]
        assert len(timeout_groups) == 1
        assert timeout_groups[0].count == 10

        # Health should be below 100 (error rate = 15/120 = 12.5% > 10%)
        assert report.health < 100


# ═══════════════════════════════════════════════════════════
#  Scenario 2: DDoS Spike Detection
# ═══════════════════════════════════════════════════════════


class TestE2EDDosSpikeDetection:
    def test_spike_degrades_health(self):
        cfg = Config(anomaly_threshold=2.0, fingerprint_cooldown_secs=0)
        engine = Engine(cfg)

        # Baseline traffic
        for i in range(50):
            engine.log(aw.INFO, "normal request %d" % i)

        baseline_health = engine.health()

        # Sudden burst of 200 errors
        for i in range(200):
            engine.log(aw.ERROR, "attack packet from 10.0.0.%d" % (i % 256))

        report = engine.audit()
        assert report.errors == 200
        # Health should have dropped significantly
        assert report.health < baseline_health
        assert report.health < 80


# ═══════════════════════════════════════════════════════════
#  Scenario 3: Correlation Detection
# ═══════════════════════════════════════════════════════════


class TestE2ECorrelationDetection:
    def test_correlated_errors_detected(self):
        engine = Engine()

        # Repeatedly log two different errors in sequence
        for _ in range(15):
            engine.log(aw.ERROR, "auth service down")
            engine.log(aw.ERROR, "user session expired")

        report = engine.audit()
        assert len(report.correlations) >= 1

        found = False
        for c in report.correlations:
            if (("auth" in c.error_a and "session" in c.error_b) or
                    ("session" in c.error_a and "auth" in c.error_b)):
                found = True
                assert c.confidence >= 0.3
                assert c.times >= 3
        assert found, "Expected correlation between auth and session errors"


# ═══════════════════════════════════════════════════════════
#  Scenario 4: Normalization Consistency
# ═══════════════════════════════════════════════════════════


class TestE2ENormalizationConsistency:
    def test_ip_grouping(self):
        engine = Engine()
        engine.log(aw.ERROR, "timeout from 192.168.1.1")
        engine.log(aw.ERROR, "timeout from 10.0.0.5")
        engine.log(aw.ERROR, "timeout from 172.16.0.1")
        report = engine.audit()
        assert len(report.top_errors) == 1
        assert report.top_errors[0].count == 3

    def test_uuid_grouping(self):
        engine = Engine()
        engine.log(aw.ERROR, "user 550e8400-e29b-41d4-a716-446655440000 not found")
        engine.log(aw.ERROR, "user 123e4567-e89b-12d3-a456-426614174000 not found")
        report = engine.audit()
        assert len(report.top_errors) == 1

    def test_url_grouping(self):
        engine = Engine()
        engine.log(aw.ERROR, "failed to fetch https://api.example.com/v1/users")
        engine.log(aw.ERROR, "failed to fetch http://other.example.com/v2/items")
        report = engine.audit()
        assert len(report.top_errors) == 1

    def test_path_grouping(self):
        engine = Engine()
        engine.log(aw.ERROR, "cannot read /var/log/app/error.log")
        engine.log(aw.ERROR, "cannot read /usr/local/bin/myapp")
        report = engine.audit()
        assert len(report.top_errors) == 1

    def test_port_number_grouping(self):
        engine = Engine()
        engine.log(aw.ERROR, "connection refused on port 54321")
        engine.log(aw.ERROR, "connection refused on port 12345")
        report = engine.audit()
        assert len(report.top_errors) == 1


# ═══════════════════════════════════════════════════════════
#  Scenario 5: Search and Filtering
# ═══════════════════════════════════════════════════════════


class TestE2ESearchAndFiltering:
    def test_text_search(self):
        engine = Engine()
        engine.log(aw.INFO, "user login success", {"user": "alice"})
        engine.log(aw.ERROR, "user login failed", {"user": "bob"})
        engine.log(aw.INFO, "page loaded")
        engine.log(aw.ERROR, "database connection lost")

        results = engine.search("login", 3600)
        assert len(results) == 2

        db_results = engine.search("database", 3600)
        assert len(db_results) == 1

    def test_context_search(self):
        engine = Engine()
        engine.log(aw.ERROR, "timeout", {"service": "auth", "region": "us-east"})
        engine.log(aw.ERROR, "timeout", {"service": "db", "region": "us-west"})
        engine.log(aw.ERROR, "timeout", {"service": "auth", "region": "eu-west"})

        results = engine.search_ctx("service", "auth", 3600)
        assert len(results) == 2

        region_results = engine.search_ctx("region", "us-west", 3600)
        assert len(region_results) == 1

    def test_time_bounded_search(self):
        engine = Engine()
        engine.log(aw.INFO, "recent entry")
        found = engine.search("recent entry", 10)
        assert len(found) == 1
        not_found = engine.search("nonexistent", 3600)
        assert len(not_found) == 0


# ═══════════════════════════════════════════════════════════
#  Scenario 6: Persistence Round-trip
# ═══════════════════════════════════════════════════════════


class TestE2EPersistenceRoundTrip:
    def test_save_load_full(self):
        engine = Engine()
        engine.log(aw.INFO, "request handled", {"status": "200"})
        engine.log(aw.ERROR, "db timeout", {"host": "db-01", "port": "5432"})
        engine.log(aw.WARN, "slow query", {"duration_ms": "1500"})
        engine.log(aw.FATAL, "out of memory")
        engine.log(aw.DEBUG, "verbose trace data")

        with tempfile.NamedTemporaryFile(suffix=".dat", delete=False) as f:
            path = f.name

        try:
            assert engine.save(path)

            engine2 = Engine()
            assert engine2.load(path)
            assert engine2.total() == 5
            assert engine2.error_count() == 2  # ERROR + FATAL
            assert engine2.warn_count() == 1

            # Search still works on loaded data
            results = engine2.search("db timeout", 86400)
            assert len(results) == 1

            # Context preserved
            ctx_results = engine2.search_ctx("host", "db-01", 86400)
            assert len(ctx_results) == 1
        finally:
            os.unlink(path)


# ═══════════════════════════════════════════════════════════
#  Scenario 7: Config Customization
# ═══════════════════════════════════════════════════════════


class TestE2EConfigCustomization:
    def test_small_buffer_evicts(self):
        cfg = Config(buffer_size=50)
        engine = Engine(cfg)

        for i in range(100):
            engine.log(aw.INFO, "message %d" % i)

        # Total counts all, but buffer only holds 50
        assert engine.total() == 100
        # Early entries should be evicted
        early = engine.search("message 0", 3600)
        assert len(early) == 0
        # Recent entries should be present
        recent = engine.search("message 99", 3600)
        assert len(recent) == 1


# ═══════════════════════════════════════════════════════════
#  Scenario 8: Edge Cases
# ═══════════════════════════════════════════════════════════


class TestE2EEdgeCases:
    def test_empty_engine(self):
        engine = Engine()
        report = engine.audit()
        assert report.total == 0
        assert report.errors == 0
        assert 0 <= report.health <= 100

        assert 0 <= engine.health() <= 100
        assert engine.search("anything", 3600) == []
        assert engine.errors(600) == []
        ts = engine.timeseries(60, 3600)
        assert isinstance(ts, list)
        assert len(ts) == 0

    def test_timeseries_zero_zero(self):
        engine = Engine()
        engine.log(aw.INFO, "x")
        ts = engine.timeseries(0, 0)
        assert isinstance(ts, list)
        assert len(ts) == 0

    def test_audit_zero(self):
        engine = Engine()
        engine.log(aw.ERROR, "test")
        r = engine.audit(0)
        assert r.total == 1

    def test_audit_negative(self):
        engine = Engine()
        engine.log(aw.ERROR, "test")
        r = engine.audit(-1)
        assert r.total == 1

    def test_very_long_message(self):
        engine = Engine()
        longmsg = "A" * 2000
        engine.log(aw.ERROR, longmsg)
        assert engine.total() == 1
        results = engine.search("AAAA", 3600)
        assert len(results) == 1
        assert len(results[0].message) == 2000

    def test_empty_message(self):
        engine = Engine()
        engine.log(aw.INFO, "")
        assert engine.total() == 1

    def test_empty_context(self):
        engine = Engine()
        engine.log(aw.ERROR, "no context", {})
        assert engine.total() == 1


# ═══════════════════════════════════════════════════════════
#  Scenario 9: Thread/Concurrent Safety
# ═══════════════════════════════════════════════════════════


class TestE2EConcurrentSafety:
    def test_concurrent_reads_and_writes(self):
        engine = Engine()
        n_writers = 8
        n_per_writer = 500
        errors = []

        def writer(tid):
            try:
                for i in range(n_per_writer):
                    if i % 5 == 0:
                        engine.log(aw.ERROR, "error from thread %d" % tid)
                    else:
                        engine.log(aw.INFO, "info from thread %d" % tid)
            except Exception as e:
                errors.append(e)

        def reader():
            try:
                for _ in range(100):
                    engine.health()
                    engine.total()
                    engine.error_count()
                    engine.search("error", 3600)
                    engine.is_anomaly()
            except Exception as e:
                errors.append(e)

        def auditor():
            try:
                for _ in range(20):
                    engine.audit()
            except Exception as e:
                errors.append(e)

        threads = []
        for t in range(n_writers):
            threads.append(threading.Thread(target=writer, args=(t,)))
        for _ in range(4):
            threads.append(threading.Thread(target=reader))
        threads.append(threading.Thread(target=auditor))

        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert len(errors) == 0, "Errors during concurrent access: %s" % errors
        assert engine.total() == n_writers * n_per_writer


# ═══════════════════════════════════════════════════════════
#  Scenario 10: Timer
# ═══════════════════════════════════════════════════════════


class TestE2ETimer:
    def test_slow_operation_logs_warn(self):
        engine = Engine()
        with Timer("slow_op", threshold_ms=10, engine=engine):
            time.sleep(0.05)
        assert engine.warn_count() == 1
        results = engine.search("slow_op", 3600)
        assert len(results) == 1
        assert "slow" in results[0].message

    def test_fast_operation_no_warn(self):
        engine = Engine()
        with Timer("fast_op", threshold_ms=5000, engine=engine):
            pass  # instant
        assert engine.warn_count() == 0
        results = engine.search("fast_op", 3600)
        assert len(results) == 0
