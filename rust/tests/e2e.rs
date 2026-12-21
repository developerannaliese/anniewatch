//! End-to-end tests for anniewatch — comprehensive lifecycle scenarios.

use anniewatch::*;
use std::sync::Arc;
use std::thread;

// ═══════════════════════════════════════════════════════════
//  Scenario 1: API Server Simulation
// ═══════════════════════════════════════════════════════════

#[test]
fn e2e_api_server_simulation() {
    let e = Engine::new(Config::default());

    // Log 100 normal requests
    for i in 0..100 {
        e.log(
            INFO,
            "GET /api/users 200 OK",
            vec![("req_id".to_string(), i.to_string())],
        );
    }

    // Log 10 errors with similar patterns (should group)
    for i in 0..10 {
        e.log(
            ERROR,
            &format!("Connection timeout to 192.168.1.{}", i + 1),
            vec![("attempt".to_string(), i.to_string())],
        );
    }

    // Log 5 warnings that escalate to errors
    for i in 0..5 {
        e.log(WARN, &format!("disk usage at {}%", 80 + i), vec![]);
    }
    for i in 0..5 {
        e.log(ERROR, &format!("disk usage at {}%", 90 + i), vec![]);
    }

    let report = e.audit(10);
    assert_eq!(report.total, 120);
    assert_eq!(report.errors, 15);

    // Connection timeouts should group into 1 group
    let timeout_groups: Vec<_> = report
        .top_errors
        .iter()
        .filter(|g| g.sample.contains("Connection timeout"))
        .collect();
    assert_eq!(timeout_groups.len(), 1);
    assert_eq!(timeout_groups[0].count, 10);

    // Health should be below 100
    assert!(report.health < 100, "expected health < 100, got {}", report.health);
}

// ═══════════════════════════════════════════════════════════
//  Scenario 2: DDoS Spike Detection
// ═══════════════════════════════════════════════════════════

#[test]
fn e2e_ddos_spike_detection() {
    let cfg = Config {
        anomaly_threshold: 2.0,
        fingerprint_cooldown_secs: 0,
        ..Config::default()
    };
    let e = Engine::new(cfg);

    // Baseline traffic
    for i in 0..50 {
        e.log(INFO, &format!("normal request {}", i), vec![]);
    }

    // Sudden burst of 200 errors
    for i in 0..200 {
        e.log(ERROR, &format!("attack packet from 10.0.0.{}", i % 256), vec![]);
    }

    let report = e.audit(10);
    assert_eq!(report.errors, 200);
    assert!(report.health < 80, "expected health < 80, got {}", report.health);
}

// ═══════════════════════════════════════════════════════════
//  Scenario 3: Correlation Detection
// ═══════════════════════════════════════════════════════════

#[test]
fn e2e_correlation_detection() {
    let e = Engine::new(Config::default());

    for _ in 0..15 {
        e.log(ERROR, "auth service down", vec![]);
        e.log(ERROR, "user session expired", vec![]);
    }

    let report = e.audit(10);
    assert!(
        !report.correlations.is_empty(),
        "expected at least 1 correlation"
    );

    let found = report.correlations.iter().any(|c| {
        (c.error_a.contains("auth") && c.error_b.contains("session"))
            || (c.error_a.contains("session") && c.error_b.contains("auth"))
    });
    assert!(found, "expected correlation between auth and session errors");

    for c in &report.correlations {
        if (c.error_a.contains("auth") && c.error_b.contains("session"))
            || (c.error_a.contains("session") && c.error_b.contains("auth"))
        {
            assert!(c.confidence >= 0.3, "expected confidence >= 0.3, got {}", c.confidence);
            assert!(c.times >= 3, "expected times >= 3, got {}", c.times);
        }
    }
}

// ═══════════════════════════════════════════════════════════
//  Scenario 4: Normalization Consistency
// ═══════════════════════════════════════════════════════════

#[test]
fn e2e_normalization_ip_grouping() {
    let e = Engine::new(Config::default());
    e.log(ERROR, "timeout from 192.168.1.1", vec![]);
    e.log(ERROR, "timeout from 10.0.0.5", vec![]);
    e.log(ERROR, "timeout from 172.16.0.1", vec![]);
    let report = e.audit(10);
    assert_eq!(report.top_errors.len(), 1);
    assert_eq!(report.top_errors[0].count, 3);
}

#[test]
fn e2e_normalization_uuid_grouping() {
    let e = Engine::new(Config::default());
    e.log(ERROR, "user 550e8400-e29b-41d4-a716-446655440000 not found", vec![]);
    e.log(ERROR, "user 123e4567-e89b-12d3-a456-426614174000 not found", vec![]);
    let report = e.audit(10);
    assert_eq!(report.top_errors.len(), 1);
}

#[test]
fn e2e_normalization_url_grouping() {
    let e = Engine::new(Config::default());
    e.log(ERROR, "failed to fetch https://api.example.com/v1/users", vec![]);
    e.log(ERROR, "failed to fetch http://other.example.com/v2/items", vec![]);
    let report = e.audit(10);
    assert_eq!(report.top_errors.len(), 1);
}

#[test]
fn e2e_normalization_path_grouping() {
    let e = Engine::new(Config::default());
    e.log(ERROR, "cannot read /var/log/app/error.log", vec![]);
    e.log(ERROR, "cannot read /usr/local/bin/myapp", vec![]);
    let report = e.audit(10);
    assert_eq!(report.top_errors.len(), 1);
}

#[test]
fn e2e_normalization_port_grouping() {
    let e = Engine::new(Config::default());
    e.log(ERROR, "connection refused on port 54321", vec![]);
    e.log(ERROR, "connection refused on port 12345", vec![]);
    let report = e.audit(10);
    assert_eq!(report.top_errors.len(), 1);
}

// ═══════════════════════════════════════════════════════════
//  Scenario 5: Search and Filtering
// ═══════════════════════════════════════════════════════════

#[test]
fn e2e_search_by_text() {
    let e = Engine::new(Config::default());
    e.log(INFO, "user login success", vec![("user".to_string(), "alice".to_string())]);
    e.log(ERROR, "user login failed", vec![("user".to_string(), "bob".to_string())]);
    e.log(INFO, "page loaded", vec![]);
    e.log(ERROR, "database connection lost", vec![]);

    let results = e.search_text("login", 3600);
    assert_eq!(results.len(), 2);

    let db_results = e.search_text("database", 3600);
    assert_eq!(db_results.len(), 1);
}

#[test]
fn e2e_search_by_context() {
    let e = Engine::new(Config::default());
    e.log(
        ERROR,
        "timeout",
        vec![
            ("service".to_string(), "auth".to_string()),
            ("region".to_string(), "us-east".to_string()),
        ],
    );
    e.log(
        ERROR,
        "timeout",
        vec![
            ("service".to_string(), "db".to_string()),
            ("region".to_string(), "us-west".to_string()),
        ],
    );
    e.log(
        ERROR,
        "timeout",
        vec![
            ("service".to_string(), "auth".to_string()),
            ("region".to_string(), "eu-west".to_string()),
        ],
    );

    let results = e.search_ctx("service", "auth", 3600);
    assert_eq!(results.len(), 2);

    let region_results = e.search_ctx("region", "us-west", 3600);
    assert_eq!(region_results.len(), 1);
}

#[test]
fn e2e_time_bounded_search() {
    let e = Engine::new(Config::default());
    e.log(INFO, "recent entry", vec![]);
    let found = e.search_text("recent entry", 10);
    assert_eq!(found.len(), 1);
    let not_found = e.search_text("nonexistent", 3600);
    assert!(not_found.is_empty());
}

// ═══════════════════════════════════════════════════════════
//  Scenario 6: Persistence Round-trip
// ═══════════════════════════════════════════════════════════

#[test]
fn e2e_persistence_round_trip() {
    let path = "/tmp/anniewatch_e2e_rust_persist.dat";

    let e1 = Engine::new(Config::default());
    e1.log(INFO, "request handled", vec![("status".to_string(), "200".to_string())]);
    e1.log(
        ERROR,
        "db timeout",
        vec![
            ("host".to_string(), "db-01".to_string()),
            ("port".to_string(), "5432".to_string()),
        ],
    );
    e1.log(WARN, "slow query", vec![("duration_ms".to_string(), "1500".to_string())]);
    e1.log(FATAL, "out of memory", vec![]);
    e1.log(DEBUG, "verbose trace data", vec![]);

    assert!(e1.save(path));

    let e2 = Engine::new(Config::default());
    assert!(e2.load(path));
    assert_eq!(e2.total(), 5);
    assert_eq!(e2.error_count(), 2); // ERROR + FATAL
    assert_eq!(e2.warn_count(), 1);

    // Search still works on loaded data
    let results = e2.search_text("db timeout", 86400);
    assert_eq!(results.len(), 1);

    // Context preserved
    let ctx_results = e2.search_ctx("host", "db-01", 86400);
    assert_eq!(ctx_results.len(), 1);

    let _ = std::fs::remove_file(path);
}

// ═══════════════════════════════════════════════════════════
//  Scenario 7: Config Customization
// ═══════════════════════════════════════════════════════════

#[test]
fn e2e_config_customization_small_buffer() {
    let cfg = Config {
        buffer_size: 50,
        ..Config::default()
    };
    let e = Engine::new(cfg);

    for i in 0..100 {
        e.log(INFO, &format!("message {}", i), vec![]);
    }

    assert_eq!(e.total(), 100);
    // Early entries should be evicted
    let early = e.search_text("message 0", 3600);
    assert!(early.is_empty(), "expected message 0 to be evicted");
    // Recent entries should be present
    let recent = e.search_text("message 99", 3600);
    assert_eq!(recent.len(), 1);
}

// ═══════════════════════════════════════════════════════════
//  Scenario 8: Edge Cases
// ═══════════════════════════════════════════════════════════

#[test]
fn e2e_edge_case_empty_engine() {
    let e = Engine::new(Config::default());
    let report = e.audit(10);
    assert_eq!(report.total, 0);
    assert_eq!(report.errors, 0);
    assert!(report.health >= 0 && report.health <= 100);

    assert!(e.health() >= 0 && e.health() <= 100);
    assert!(e.search_text("anything", 3600).is_empty());
    assert!(e.errors(600).is_empty());
    let ts = e.timeseries(60, 3600);
    assert!(ts.is_empty());
}

#[test]
fn e2e_edge_case_timeseries_zero() {
    let e = Engine::new(Config::default());
    e.log(INFO, "x", vec![]);
    let ts = e.timeseries(0, 0);
    assert!(ts.is_empty());
}

#[test]
fn e2e_edge_case_audit_zero() {
    let e = Engine::new(Config::default());
    e.log(ERROR, "test", vec![]);
    let r = e.audit(0);
    assert_eq!(r.total, 1);
}

#[test]
fn e2e_edge_case_very_long_message() {
    let e = Engine::new(Config::default());
    let longmsg = "A".repeat(2000);
    e.log(ERROR, &longmsg, vec![]);
    assert_eq!(e.total(), 1);
    let results = e.search_text("AAAA", 3600);
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].message.len(), 2000);
}

#[test]
fn e2e_edge_case_empty_message() {
    let e = Engine::new(Config::default());
    e.log(INFO, "", vec![]);
    assert_eq!(e.total(), 1);
}

#[test]
fn e2e_edge_case_empty_context() {
    let e = Engine::new(Config::default());
    e.log(ERROR, "no context", vec![]);
    assert_eq!(e.total(), 1);
}

// ═══════════════════════════════════════════════════════════
//  Scenario 9: Thread/Concurrent Safety
// ═══════════════════════════════════════════════════════════

#[test]
fn e2e_concurrent_safety() {
    let engine = Arc::new(Engine::new(Config::default()));
    let n_writers = 8;
    let n_per_writer = 500;
    let mut handles = Vec::new();

    // Writers
    for t in 0..n_writers {
        let eng = engine.clone();
        handles.push(thread::spawn(move || {
            for i in 0..n_per_writer {
                if i % 5 == 0 {
                    eng.log(ERROR, &format!("error from thread {}", t), vec![]);
                } else {
                    eng.log(INFO, &format!("info from thread {}", t), vec![]);
                }
            }
        }));
    }

    // Readers
    for _ in 0..4 {
        let eng = engine.clone();
        handles.push(thread::spawn(move || {
            for _ in 0..100 {
                let _ = eng.health();
                let _ = eng.total();
                let _ = eng.error_count();
                let _ = eng.search_text("error", 3600);
                let _ = eng.is_anomaly();
            }
        }));
    }

    // Audit readers
    {
        let eng = engine.clone();
        handles.push(thread::spawn(move || {
            for _ in 0..20 {
                let _ = eng.audit(10);
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    assert_eq!(engine.total(), (n_writers * n_per_writer) as i32);
}

// ═══════════════════════════════════════════════════════════
//  Scenario 10: Timer
// ═══════════════════════════════════════════════════════════

#[test]
fn e2e_timer_slow_operation() {
    // Timer uses global engine, so we test via the global API
    anniewatch::reset();
    {
        let mut timer = Timer::new("slow_op_e2e_rust", 10, vec![]);
        std::thread::sleep(std::time::Duration::from_millis(30));
        let ms = timer.stop();
        assert!(ms >= 10, "expected >= 10ms, got {}", ms);
    }
    let results = anniewatch::search("slow_op_e2e_rust", 3600);
    assert_eq!(results.len(), 1);
    assert!(results[0].message.contains("slow"));
}

#[test]
fn e2e_timer_fast_operation() {
    anniewatch::reset();
    {
        let mut timer = Timer::new("fast_op_e2e_rust", 5000, vec![]);
        timer.stop();
    }
    let results = anniewatch::search("fast_op_e2e_rust", 3600);
    assert!(results.is_empty());
}
