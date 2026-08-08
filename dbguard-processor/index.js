// /opt/dbguard-processor/index.js

const express = require('express');
const { initDB, closePool } = require('./db');
const { processEvents } = require('./processor');
const dashboardRoutes = require('./routes');
const { scheduleDailyReport } = require('./reporter');
const cors = require('cors');

require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 4000;

// ─── MIDDLEWARE ───────────────────────────────────────────────────────────────

app.use(express.json({ limit: '200mb' }));
app.use(cors());

app.set('json replacer', (key, value) => {
    if (value !== null && typeof value === 'object' && value.constructor) {
        const name = value.constructor.name;
        if (!['Object', 'Array', 'String', 'Number', 'Boolean', 'Date'].includes(name)) {
            if (typeof value.getData === 'function') return '[LOB]';
            if (typeof value.toString === 'function') return value.toString();
            return undefined;
        }
    }
    return value;
});

// ─── ROUTES ───────────────────────────────────────────────────────────────────


// Intelligent Sensisitive Data Monitoring DBSheild AI


app.use('/dashboard', dashboardRoutes);

app.use('/dashboard/reports/v2', require('./routesv2'));

app.get('/health', (req, res) => {
    res.json({ status: 'ok', timestamp: new Date().toISOString() });
});

// ─── INGEST ───────────────────────────────────────────────────────────────────

const CHUNK_SIZE    = 50;   // events per parallel chunk
const MAX_PARALLEL  = 4;    // max concurrent chunks — bounded by pool size (poolMax=10)
const CATCHUP_THRESHOLD = 100; // batches larger than this skip AI

app.post('/ingest', async (req, res) => {
    try {
        const { events } = req.body;

        if (!events || !Array.isArray(events) || events.length === 0) {
            return res.status(400).json({ error: 'No events provided' });
        }

        console.log(`[Ingest] Received ${events.length} event(s) from collector.`);

        const isCatchup = events.length > CATCHUP_THRESHOLD;
        if (isCatchup) {
            console.log(`[Ingest] Catchup batch detected (${events.length} events) — AI disabled for this batch.`);
        }

        // Split into chunks
        const chunks = [];
        for (let i = 0; i < events.length; i += CHUNK_SIZE) {
            chunks.push(events.slice(i, i + CHUNK_SIZE));
        }

        let totalProcessed = 0;
        let totalFailed = 0;

        // Process chunks in parallel waves — MAX_PARALLEL at a time
        // This avoids exhausting the DB connection pool (poolMax=10)
        for (let i = 0; i < chunks.length; i += MAX_PARALLEL) {
            const wave = chunks.slice(i, i + MAX_PARALLEL);

            const results = await Promise.all(
                wave.map(chunk => processEvents(chunk, isCatchup))
            );

            for (const result of results) {
                totalProcessed += result.processed;
                totalFailed    += result.failed;
            }

            console.log(
                `[Ingest] Wave ${Math.floor(i / MAX_PARALLEL) + 1}/${Math.ceil(chunks.length / MAX_PARALLEL)} complete — ` +
                `processed so far: ${totalProcessed}`
            );
        }

        res.json({
            status:     'ok',
            received:   events.length,
            processed:  totalProcessed,
            failed:     totalFailed,
            catchup:    isCatchup
        });

    } catch (err) {
        console.error('[Ingest] Error:', err.message);
        res.status(500).json({ error: err.message });
    }
});

// ─── GRACEFUL SHUTDOWN ────────────────────────────────────────────────────────

process.on('SIGINT', async () => {
    console.log('\n[Server] Shutting down gracefully...');
    await closePool();
    process.exit(0);
});

process.on('SIGTERM', async () => {
    console.log('\n[Server] SIGTERM received. Shutting down...');
    await closePool();
    process.exit(0);
});

// ─── START ────────────────────────────────────────────────────────────────────

async function main() {
    try {
        console.log('===========================================');
        console.log('  DBGuard — Processor Service v2');
        console.log('===========================================');

        await initDB();
        scheduleDailyReport();

        app.listen(PORT, () => {
            console.log(`[Server] Listening on port ${PORT}`);
            console.log(`[Server] Health → http://localhost:${PORT}/health`);
            console.log(`[Server] Ingest → http://localhost:${PORT}/ingest`);
            console.log(`[Server] Chunk size: ${CHUNK_SIZE} | Parallel waves: ${MAX_PARALLEL}`);
            console.log('===========================================\n');
        });

    } catch (err) {
        console.error('[FATAL] Processor failed to start:', err.message);
        process.exit(1);
    }
}

main();