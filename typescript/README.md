# anniewatch

Embeddable log intelligence for JavaScript/TypeScript. Zero dependencies.

You already have logs. anniewatch makes them smart — groups similar errors, detects anomalies, finds correlations, and scores system health. All in-process, no external services.

## Install

```bash
npm install anniewatch
```

## Usage

```typescript
import * as aw from 'anniewatch';

// Log errors with optional context
aw.log(aw.ERROR, 'connection refused to db:5432');
aw.log(aw.ERROR, 'connection refused to db:5433', { host: 'db-01' });

// Get a full report
const r = aw.audit();
console.log(r.health);        // 0-100
console.log(r.topErrors);     // grouped and ranked
console.log(r.anomalies);     // detected spikes
console.log(r.correlations);  // co-occurring errors
console.log(r.json());        // JSON export

// Health check
if (aw.health() < 50)
    console.error('System degraded');

// Alert on anomalies
aw.onSpike((a) => console.log(`ALERT: ${a.description}`));

// Search
const entries = aw.search('timeout', 600);

// Separate instances
const payments = aw.create(10000);
payments.log(aw.ERROR, 'payment declined');
```

## What it does

- **Groups similar errors** — `db:5432` and `db:5433` become one pattern
- **Detects anomalies** — z-score catches error rate spikes in real time
- **Finds correlations** — errors that consistently co-occur
- **Tracks escalations** — warnings that become errors
- **Captures fingerprints** — state snapshots when things go wrong
- **Scores health** — 0 to 100

## License

MIT
