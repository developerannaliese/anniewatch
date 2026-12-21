"""
Example: API server with DDoS detection
Run: python api_server.py
"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', 'python'))

import random
import anniewatch as aw

random.seed(42)
print("\n  anniewatch — DDoS detection example")
print("  ────────────────────────────────────\n")

# Alert on spikes
def on_alert(anomaly):
    print(f"  ** ALERT: {anomaly.description}")
aw.on_spike(on_alert)

# Normal traffic
print("  Phase 1: Normal traffic (100 requests)...")
for i in range(100):
    aw.log(aw.INFO, "GET /api/data 200")
    if random.randint(0, 19) == 0:
        aw.log(aw.ERROR, "GET /api/data 500 — db timeout")

print(f"  Health: {aw.health()}/100\n")

# DDoS attack
print("  Phase 2: DDoS attack (500 auth failures)...")
for i in range(500):
    aw.log(aw.ERROR, f"POST /login 401 — invalid credentials from 10.0.0.{random.randint(0, 254)}")

r = aw.audit()
print(f"\n  Health: {r.health}/100")
print(f"  Anomaly detected: {'YES' if r.anomaly else 'no'}")
print(f"  Error rate: {int(r.error_rate * 100)}%")
print("  Top errors:")
for g in r.top_errors[:5]:
    print(f"    {g.count}x  {g.sample[:60]}")
print("\n  ────────────────────────────────────\n")
