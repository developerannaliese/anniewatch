/**
 * Example: API server with DDoS detection
 * Run: npx tsx api_server.ts
 */
import * as aw from '../../typescript/src/index';

console.log('\n  anniewatch — DDoS detection example');
console.log('  ────────────────────────────────────\n');

aw.onSpike((a) => {
    console.log(`  ** ALERT: ${a.description}`);
});

// Normal traffic
console.log('  Phase 1: Normal traffic (100 requests)...');
for (let i = 0; i < 100; i++) {
    aw.log(aw.INFO, 'GET /api/data 200');
    if (Math.random() < 0.05)
        aw.log(aw.ERROR, 'GET /api/data 500 — db timeout');
}
console.log(`  Health: ${aw.health()}/100\n`);

// DDoS attack
console.log('  Phase 2: DDoS attack (500 auth failures)...');
for (let i = 0; i < 500; i++) {
    aw.log(aw.ERROR, `POST /login 401 — invalid credentials from 10.0.0.${Math.floor(Math.random() * 255)}`);
}

const r = aw.audit();
console.log(`\n  Health: ${r.health}/100`);
console.log(`  Anomaly detected: ${r.anomaly ? 'YES' : 'no'}`);
console.log(`  Error rate: ${Math.round(r.errorRate * 100)}%`);
console.log('  Top errors:');
for (const g of r.topErrors.slice(0, 5)) {
    console.log(`    ${g.count}x  ${g.sample.substring(0, 60)}`);
}
console.log('\n  ────────────────────────────────────\n');
