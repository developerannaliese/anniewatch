// Example: API server with DDoS detection
// Build: cargo build --example api_server (from rust/ directory)
use anniewatch;

fn main() {
    println!("\n  anniewatch — DDoS detection example");
    println!("  ────────────────────────────────────\n");

    // Normal traffic
    println!("  Phase 1: Normal traffic (100 requests)...");
    for i in 0..100 {
        anniewatch::log(anniewatch::INFO, "GET /api/data 200", vec![]);
        if i % 20 == 0 {
            anniewatch::log(anniewatch::ERROR, "GET /api/data 500 — db timeout", vec![]);
        }
    }
    println!("  Health: {}/100\n", anniewatch::health());

    // DDoS attack
    println!("  Phase 2: DDoS attack (500 auth failures)...");
    for i in 0..500 {
        anniewatch::log(
            anniewatch::ERROR,
            &format!("POST /login 401 — invalid credentials from 10.0.0.{}", i % 255),
            vec![],
        );
    }

    let r = anniewatch::audit();
    println!("\n  Health: {}/100", r.health);
    println!("  Anomaly detected: {}", if r.anomaly { "YES" } else { "no" });
    println!("  Error rate: {}%", (r.error_rate * 100.0) as i32);
    println!("  Top errors:");
    for g in r.top_errors.iter().take(5) {
        let sample: String = g.sample.chars().take(60).collect();
        println!("    {}x  {}", g.count, sample);
    }
    println!("\n  ────────────────────────────────────\n");
}
