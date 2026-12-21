"""Tests for anniewatch."""

import json
import os
import tempfile
import threading
import time

import anniewatch as aw
from anniewatch.core import normalize, Engine, Config


class TestBasicLogging:
    def setup_method(self):
        self.engine = Engine()

    def test_log_and_count(self):
        self.engine.log(aw.INFO, "hello")
        self.engine.log(aw.ERROR, "fail")
        self.engine.log(aw.WARN, "warning")
        assert self.engine.total() == 3
        assert self.engine.error_count() == 1
        assert self.engine.warn_count() == 1

    def test_log_levels(self):
        self.engine.log(aw.DEBUG, "debug msg")
        self.engine.log(aw.INFO, "info msg")
        self.engine.log(aw.WARN, "warn msg")
        self.engine.log(aw.ERROR, "error msg")
        self.engine.log(aw.FATAL, "fatal msg")
        assert self.engine.total() == 5
        assert self.engine.error_count() == 2  # ERROR + FATAL

    def test_log_with_context(self):
        self.engine.log(aw.ERROR, "db timeout", {"host": "db-01", "port": "5432"})
        results = self.engine.search("db timeout")
        assert len(results) == 1
        assert results[0].ctx["host"] == "db-01"


class TestNormalization:
    def test_ip_address(self):
        assert "<IP>" in normalize("Connection from 192.168.1.1 failed")

    def test_ip_invalid_octet(self):
        result = normalize("Value 999.999.999.999 is bad")
        assert "<IP>" not in result

    def test_url(self):
        assert "<URL>" in normalize("Failed to reach https://api.example.com/v1/users")
        assert "<URL>" in normalize("Error at http://localhost:8080/health")

    def test_uuid(self):
        result = normalize("Request 550e8400-e29b-41d4-a716-446655440000 failed")
        assert "<UUID>" in result

    def test_uuid_uppercase(self):
        result = normalize("ID: 550E8400-E29B-41D4-A716-446655440000")
        assert "<UUID>" in result

    def test_timestamp_full(self):
        result = normalize("Error at 2024-01-15T14:30:00.123")
        assert "<TS>" in result
        assert "2024" not in result

    def test_timestamp_date(self):
        result = normalize("Date: 2024-01-15 is invalid")
        assert "<TS>" in result

    def test_timestamp_space_separator(self):
        result = normalize("Error at 2024-01-15 14:30:00")
        assert "<TS>" in result

    def test_unix_path(self):
        result = normalize("Failed to read /var/log/app/error.log")
        assert "<PATH>" in result

    def test_windows_path(self):
        result = normalize("Cannot open C:\\Users\\admin\\config.ini")
        assert "<PATH>" in result

    def test_email(self):
        result = normalize("Sent to user+tag@example.com failed")
        assert "<EMAIL>" in result

    def test_hex_string(self):
        result = normalize("Hash: deadbeefcafebabe01234567")
        assert "<HEX>" in result

    def test_short_hex_not_replaced(self):
        result = normalize("Code: abcd")
        assert "<HEX>" not in result
        assert "abcd" in result

    def test_json_blob(self):
        result = normalize('Got response {"status":"error","code":500}')
        assert "<JSON>" in result

    def test_large_number(self):
        result = normalize("Process 12345 crashed")
        assert "<N>" in result

    def test_small_number_kept(self):
        result = normalize("Error code 42")
        assert "42" in result
        assert "<N>" not in result

    def test_multiple_patterns(self):
        msg = "User user@test.com from 10.0.0.1 hit https://api.test.com at 2024-01-01T00:00:00"
        result = normalize(msg)
        assert "<EMAIL>" in result
        assert "<IP>" in result
        assert "<URL>" in result
        assert "<TS>" in result


class TestErrorGrouping:
    def setup_method(self):
        self.engine = Engine()

    def test_same_errors_grouped(self):
        self.engine.log(aw.ERROR, "db timeout on 192.168.1.1")
        self.engine.log(aw.ERROR, "db timeout on 10.0.0.2")
        report = self.engine.audit()
        # Both should normalize to the same signature
        assert len(report.top_errors) == 1
        assert report.top_errors[0].count == 2

    def test_different_errors_separate(self):
        self.engine.log(aw.ERROR, "db timeout")
        self.engine.log(aw.ERROR, "auth failed")
        report = self.engine.audit()
        assert len(report.top_errors) == 2


class TestSearch:
    def setup_method(self):
        self.engine = Engine()

    def test_text_search(self):
        self.engine.log(aw.INFO, "user logged in")
        self.engine.log(aw.ERROR, "user logged out")
        self.engine.log(aw.INFO, "system started")
        results = self.engine.search("user")
        assert len(results) == 2

    def test_text_search_no_match(self):
        self.engine.log(aw.INFO, "hello world")
        results = self.engine.search("foobar")
        assert len(results) == 0

    def test_context_search(self):
        self.engine.log(aw.ERROR, "timeout", {"host": "db-01"})
        self.engine.log(aw.ERROR, "timeout", {"host": "db-02"})
        self.engine.log(aw.ERROR, "timeout", {"host": "db-01"})
        results = self.engine.search_ctx("host", "db-01")
        assert len(results) == 2


class TestAuditReport:
    def setup_method(self):
        self.engine = Engine()

    def test_basic_report(self):
        self.engine.log(aw.INFO, "ok")
        self.engine.log(aw.ERROR, "fail")
        self.engine.log(aw.WARN, "slow")
        report = self.engine.audit()
        assert report.total == 3
        assert report.errors == 1
        assert report.warns == 1

    def test_error_rate(self):
        for _ in range(10):
            self.engine.log(aw.INFO, "ok")
        self.engine.log(aw.ERROR, "fail")
        report = self.engine.audit()
        assert abs(report.error_rate - 1 / 11) < 0.001


class TestHealthScore:
    def setup_method(self):
        self.engine = Engine()

    def test_healthy_system(self):
        for _ in range(100):
            self.engine.log(aw.INFO, "ok")
        assert self.engine.health() == 100

    def test_unhealthy_system(self):
        for _ in range(100):
            self.engine.log(aw.ERROR, "fail")
        h = self.engine.health()
        assert h < 100


class TestJsonExport:
    def setup_method(self):
        self.engine = Engine()

    def test_json_valid(self):
        self.engine.log(aw.ERROR, "fail")
        self.engine.log(aw.WARN, "slow")
        report = self.engine.audit()
        data = json.loads(report.json())
        assert "health" in data
        assert "total" in data
        assert "errors" in data
        assert "warns" in data
        assert "error_rate" in data
        assert "anomaly" in data
        assert "top_errors" in data
        assert "anomalies" in data
        assert "correlations" in data

    def test_json_top_errors(self):
        self.engine.log(aw.ERROR, "db timeout")
        report = self.engine.audit()
        data = json.loads(report.json())
        assert len(data["top_errors"]) >= 1
        assert data["top_errors"][0]["count"] >= 1


class TestSaveLoad:
    def setup_method(self):
        self.engine = Engine()

    def test_save_load_round_trip(self):
        self.engine.log(aw.INFO, "hello")
        self.engine.log(aw.ERROR, "fail")
        self.engine.log(aw.WARN, "slow", {"key": "val"})

        with tempfile.NamedTemporaryFile(mode="w", suffix=".dat", delete=False) as f:
            path = f.name

        try:
            assert self.engine.save(path)

            engine2 = Engine()
            assert engine2.load(path)
            assert engine2.total() == 3
            assert engine2.error_count() == 1
            assert engine2.warn_count() == 1
        finally:
            os.unlink(path)

    def test_load_nonexistent(self):
        engine = Engine()
        assert not engine.load("/nonexistent/path/file.dat")

    def test_save_load_preserves_context(self):
        self.engine.log(aw.ERROR, "db timeout", {"host": "db-01", "port": "5432"})

        with tempfile.NamedTemporaryFile(mode="w", suffix=".dat", delete=False) as f:
            path = f.name

        try:
            assert self.engine.save(path)
            engine2 = Engine()
            assert engine2.load(path)
            results = engine2.search("db timeout")
            assert len(results) == 1
            assert results[0].ctx["host"] == "db-01"
            assert results[0].ctx["port"] == "5432"
        finally:
            os.unlink(path)


class TestTimer:
    def test_fast_operation_no_warn(self):
        engine = Engine()
        with aw.Timer("fast_op", threshold_ms=1000, engine=engine):
            pass  # instant
        assert engine.warn_count() == 0

    def test_slow_operation_logs_warn(self):
        engine = Engine()
        with aw.Timer("slow_op", threshold_ms=10, engine=engine):
            time.sleep(0.05)
        assert engine.warn_count() == 1
        results = engine.search("slow_op")
        assert len(results) == 1
        assert "slow" in results[0].message

    def test_timer_elapsed(self):
        with aw.Timer("op", threshold_ms=99999) as t:
            time.sleep(0.02)
            ms = t.elapsed()
        assert ms >= 15  # allow some tolerance


class TestConfig:
    def test_custom_config(self):
        cfg = Config(buffer_size=100, anomaly_threshold=5.0)
        engine = Engine(cfg)
        # Should not crash, should use the config
        for i in range(200):
            engine.log(aw.INFO, "msg %d" % i)
        # Buffer should be capped at 100
        assert engine.total() == 200  # total counts all, ring is capped

    def test_default_config_values(self):
        cfg = Config()
        assert cfg.buffer_size == 50000
        assert cfg.anomaly_threshold == 3.0
        assert cfg.correlation_window_secs == 60
        assert cfg.fingerprint_cooldown_secs == 60
        assert cfg.max_fingerprints == 50
        assert cfg.max_groups == 2000
        assert cfg.trend_window_secs == 300


class TestThreadSafety:
    def test_concurrent_logging(self):
        engine = Engine()
        n_threads = 8
        n_per_thread = 500
        errors = []

        def worker(tid):
            try:
                for i in range(n_per_thread):
                    engine.log(aw.INFO, "thread %d msg %d" % (tid, i))
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=worker, args=(t,)) for t in range(n_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert len(errors) == 0
        assert engine.total() == n_threads * n_per_thread


class TestModuleLevelApi:
    def setup_method(self):
        aw.reset()

    def test_module_log_and_audit(self):
        aw.log(aw.INFO, "hello")
        aw.log(aw.ERROR, "fail")
        report = aw.audit()
        assert report.total == 2
        assert report.errors == 1

    def test_module_health(self):
        for _ in range(100):
            aw.log(aw.INFO, "ok")
        assert aw.health() == 100

    def test_module_search(self):
        aw.log(aw.INFO, "find me")
        aw.log(aw.INFO, "not this")
        results = aw.search("find")
        assert len(results) == 1


class TestReset:
    def test_reset_clears_state(self):
        engine = Engine()
        engine.log(aw.ERROR, "fail")
        engine.log(aw.WARN, "warn")
        assert engine.total() == 2
        engine.reset()
        assert engine.total() == 0
        assert engine.error_count() == 0
        assert engine.warn_count() == 0


class TestLevelStr:
    def test_all_levels(self):
        assert aw.level_str(aw.DEBUG) == "DEBUG"
        assert aw.level_str(aw.INFO) == "INFO"
        assert aw.level_str(aw.WARN) == "WARN"
        assert aw.level_str(aw.ERROR) == "ERROR"
        assert aw.level_str(aw.FATAL) == "FATAL"

    def test_unknown_level(self):
        assert aw.level_str(99) == "?"


class TestTimeseries:
    def test_timeseries_returns_data(self):
        engine = Engine()
        for _ in range(5):
            engine.log(aw.INFO, "ok")
        for _ in range(3):
            engine.log(aw.ERROR, "fail")
        ts = engine.timeseries(window=60, span=3600)
        assert len(ts) >= 1
        total = sum(tp.total for tp in ts)
        assert total == 8


class TestTimeseriesZeroWindow:
    def test_timeseries_zero_window(self):
        e = Engine()
        e.log(aw.INFO, "x")
        ts = e.timeseries(0, 600)
        assert isinstance(ts, list)

    def test_timeseries_zero_span(self):
        e = Engine()
        e.log(aw.INFO, "x")
        ts = e.timeseries(60, 0)
        assert isinstance(ts, list)
        assert len(ts) == 0
