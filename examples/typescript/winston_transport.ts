/**
 * Example: anniewatch as a Winston transport
 *
 * Usage:
 *   npm install winston
 *   npx tsx winston_transport.ts
 *
 * This shows how to bridge Winston's logging into anniewatch so you get
 * log intelligence (anomaly detection, error grouping, health scores)
 * on top of your existing Winston setup.
 */
import * as aw from '../../typescript/src/index';
import Transport from 'winston-transport';

const LEVEL_MAP: Record<string, 0 | 1 | 2 | 3 | 4> = {
    silly: aw.DEBUG,
    debug: aw.DEBUG,
    verbose: aw.DEBUG,
    info: aw.INFO,
    warn: aw.WARN,
    error: aw.ERROR,
};

/**
 * Winston transport that forwards log entries into anniewatch.
 *
 * ```ts
 * import winston from 'winston';
 *
 * const logger = winston.createLogger({
 *     transports: [
 *         new winston.transports.Console(),
 *         new AnnieWatchTransport(),
 *     ],
 * });
 *
 * logger.error('db timeout', { host: 'db-01' });
 *
 * // Later: get intelligence
 * const report = aw.audit();
 * console.log(`Health: ${report.health}/100`);
 * ```
 */
class AnnieWatchTransport extends Transport {
    private engine: aw.Engine | null;

    constructor(opts: Transport.TransportStreamOptions & { engine?: aw.Engine } = {}) {
        super(opts);
        this.engine = opts.engine ?? null;
    }

    log(info: { level: string; message: string; [key: string]: unknown }, callback: () => void) {
        const level = LEVEL_MAP[info.level] ?? aw.INFO;

        // Extract context: everything except level, message, and Symbol keys
        const ctx: Record<string, string> = {};
        for (const [k, v] of Object.entries(info)) {
            if (k !== 'level' && k !== 'message' && typeof v === 'string') {
                ctx[k] = v;
            }
        }

        if (this.engine) {
            this.engine.log(level, info.message, ctx);
        } else {
            aw.log(level, info.message, ctx);
        }

        callback();
    }
}

// ── Demo ─────────────────────────────────────────────────────

if (require.main === module) {
    console.log('\n  anniewatch — Winston transport example');
    console.log('  ──────────────────────────────────────\n');

    // Simulate Winston-style log calls going through the transport
    const transport = new AnnieWatchTransport();

    transport.log({ level: 'info', message: 'server started on port 3000' }, () => {});
    transport.log({ level: 'info', message: 'connected to database' }, () => {});
    transport.log({ level: 'error', message: 'query timeout', host: 'db-01' }, () => {});
    transport.log({ level: 'warn', message: 'connection pool near limit' }, () => {});
    transport.log({ level: 'error', message: 'query timeout', host: 'db-02' }, () => {});

    const report = aw.audit();
    console.log(`  Health: ${report.health}/100`);
    console.log(`  Total entries: ${report.total}`);
    console.log(`  Errors: ${report.errors}`);
    console.log(`  Top errors:`);
    for (const g of report.topErrors) {
        console.log(`    ${g.count}x  ${g.sample}`);
    }
    console.log('\n  ──────────────────────────────────────\n');
}

export { AnnieWatchTransport };
