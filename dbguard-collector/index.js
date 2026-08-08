// // /opt/dbguard/index.js
// // Phase 1c — Rewritten:
// //   - Single source: Unified Audit Trail only (no three-way merge)
// //   - ENTRY_ID advanced ONLY after successful send to processor
// //   - Local file buffer for events when processor is down (no silent loss)
// //   - LogMiner used only for SQL_UNDO enrichment on UPDATE/DELETE
// //   - adump_reader removed (covered by SYSTEM audit policy)

// const axios = require('axios');
// const fs = require('fs');
// const path = require('path');
// const { collectIPSessions } = require('./ip_fetcher');

// require('dotenv').config();

// const { collectAuditEvents, saveLastPollTime } = require('./audit_fetcher');
// const { fetchUndoForEvents } = require('./collector');

// const POLL_INTERVAL = parseInt(process.env.POLL_INTERVAL || '10') * 1000;
// const PROCESSOR_URL = process.env.PROCESSOR_URL;
// const BUFFER_FILE = process.env.BUFFER_FILE || '/opt/dbguard/event_buffer.jsonl';

// // ─── LOCAL BUFFER ─────────────────────────────────────────────────────────────
// // If the processor is unreachable, events are written to a local JSONL file.
// // On the next successful poll, buffered events are retried first.
// // This prevents silent data loss when the processor restarts or is briefly down.

// function bufferEvents(events) {
//     try {
//         const lines = events.map(e => JSON.stringify(e)).join('\n') + '\n';
//         fs.appendFileSync(BUFFER_FILE, lines);
//         console.log(`[Buffer] Wrote ${events.length} event(s) to local buffer.`);
//     } catch (e) {
//         console.error('[Buffer] Failed to write to buffer file:', e.message);
//     }
// }
// function readBuffer() {
//     try {
//         if (!fs.existsSync(BUFFER_FILE)) return [];
//         const content = fs.readFileSync(BUFFER_FILE, 'utf8').trim();
//         if (!content) return [];
//         const events = content.split('\n')
//             .filter(l => l.trim())
//             .map(l => {
//                 try { return JSON.parse(l); } catch (e) { return null; }
//             })
//             .filter(Boolean);
//         console.log(`[Buffer] Read ${events.length} buffered event(s) for replay.`);
//         return events;
//     } catch (e) {
//         console.error('[Buffer] Failed to read buffer file:', e.message);
//         return [];
//     }
// }

// function clearBuffer() {
//     try {
//         if (fs.existsSync(BUFFER_FILE)) {
//             fs.unlinkSync(BUFFER_FILE);
//             console.log('[Buffer] Cleared after successful send.');
//         }
//     } catch (e) {
//         console.error('[Buffer] Failed to clear buffer file:', e.message);
//     }
// }

// // ─── UNDO ENRICHMENT ──────────────────────────────────────────────────────────
// // Attaches SQL_UNDO (before-image) to UPDATE/DELETE events via LogMiner.
// // This is best-effort — if LogMiner fails, events still go through without undo.

// async function enrichWithUndo(events) {

//     try {
//         const undoMap = await fetchUndoForEvents(events);
//         console.log('[Enrichment] undoMap keys:', [...undoMap.keys()]); // ADD THIS
//         console.log('[Enrichment] Expected keys:', events
//             .filter(e => ['UPDATE','DELETE'].includes(e.operation))
//             .map(e => `${e.db_user}|${e.object_name}|${e.scn}`)
//         );
//         if (undoMap.size === 0) return events;

//         return events.map(e => {
//             if (['UPDATE', 'DELETE'].includes(e.operation) && e.scn) {
//                 const key = `${e.db_user}|${e.object_name}|${e.scn}`;
//                 const undo = undoMap.get(key);
//                 if (undo) return { ...e, sql_undo: undo };
//             }
//             return e;
//         });
//     } catch (err) {
//         console.error('[Enrichment] UNDO enrichment failed (non-fatal):', err.message);
//         return events; // Continue without undo
//     }
// }

// // ─── SANITIZE ─────────────────────────────────────────────────────────────────
// // Final normalization before sending. Ensures no Oracle internal types leak out.

// function sanitizeEvents(events) {

//     for (const e of events) {
//         if(e.operation === 'DELETE' || e.operation === 'UPDATE') {
//             console.log('DELETE/UPDATE event:', e);
//             console.log('SQL UNDO Received', e.sql_undo);
//             console.warn(`[Sanitize] WARNING: DELETE/UPDATE event without SQL_UNDO:\n${JSON.stringify(e, null, 2)}`);
//         }
//     }

//     return events.map(e => ({
//         entry_id: e.entry_id || null,
//         source: e.source || 'UNIFIED_AUDIT',
//         event_category: e.event_category || 'OTHER',
//         event_time: e.event_time ? new Date(e.event_time).toISOString() : new Date().toISOString(),
//         operation: e.operation || null,
//         schema_name: e.object_schema || null,
//         table_name: e.object_name || null,
//         object_type: e.object_type || null,
//         db_user: e.db_user || null,
//         os_user: e.os_user || null,
//         client_host: e.client_host || null,
//         client_program: e.client_program || null,
//         client_identifier: e.client_identifier || null,
//         proxy_user: e.proxy_user || null,
//         auth_type: e.auth_type || null,
//         sql_text: e.sql_text ? String(e.sql_text).replace(/\u0000/g, '').trim() : null,
//         sql_redo: e.sql_text ? String(e.sql_text).replace(/\u0000/g, '').trim() : null,
//         sql_undo: e.sql_undo ? String(e.sql_undo) : null,
//         sql_binds: e.sql_binds ? String(e.sql_binds) : null,
//         return_code: e.return_code ?? 0,
//         event_status: e.event_status || 'UNKNOWN',
//         audit_policies: e.audit_policies || null,
//         fga_policy_name: e.fga_policy_name || null,
//         session_id: e.session_id ? String(e.session_id) : null,
//         scn: e.scn || null,
//         system_privilege: e.system_privilege || null,
//         object_privileges: e.object_privileges || null,
//         is_sensitive: e.is_sensitive || 0,
//         global_user_id: e.global_user_id || null
//     }));
// }

// // ─── SEND TO PROCESSOR ────────────────────────────────────────────────────────

// async function sendToProcessor(events) {
//     try {
//         const response = await axios.post(
//             PROCESSOR_URL,
//             { events },
//             {
//                 headers: { 'Content-Type': 'application/json' },
//                 timeout: 300000
//             }
//         );

//         if (response.status !== 200) {
//             throw new Error(`Unexpected status: ${response.status}`);
//         }

//         console.log(`[Sender] Sent ${events.length} event(s). Processor status: ${response.status}`);
//         return true;

//     } catch (err) {
//         console.error('[Sender] Failed to reach processor:', err.message);
//         return false;
//     }
// }

// // ─── POLL ─────────────────────────────────────────────────────────────────────

// function readBuffer() {
//     try {
//         if (!fs.existsSync(BUFFER_FILE)) return [];
//         const content = fs.readFileSync(BUFFER_FILE, 'utf8').trim();
//         if (!content) return [];
//         const events = content.split('\n')
//             .filter(l => l.trim())
//             .map(l => {
//                 try { return JSON.parse(l); } catch (e) { return null; }
//             })
//             .filter(Boolean);
//         console.log(`[Buffer] Read ${events.length} buffered event(s) for replay.`);
//         return events;
//     } catch (e) {
//         console.error('[Buffer] Failed to read buffer file:', e.message);
//         return [];
//     }
// }

// function clearBuffer() {
//     try {
//         if (fs.existsSync(BUFFER_FILE)) {
//             fs.unlinkSync(BUFFER_FILE);
//             console.log('[Buffer] Cleared after successful send.');
//         }
//     } catch (e) {
//         console.error('[Buffer] Failed to clear buffer file:', e.message);
//     }
// }



// async function poll() {
//     console.log(`\n[Poll] ── Cycle start: ${new Date().toISOString()} ──`);

//     try {
//         // ── Step 1a: Fetch new audit events from UAT
//         const fetchResult = await collectAuditEvents();
//         const { events: freshEvents = [], maxPollTime } = fetchResult || {};

//         // ── Step 1b: Fetch IP session records from trigger staging table
//         const ipSessions = await collectIPSessions();
//         if (ipSessions.length > 0) {
//             try {
//                 await axios.post(
//                     `${PROCESSOR_URL.replace('/ingest', '')}/dashboard/ingest-ip-sessions`,
//                     { sessions: ipSessions },
//                     { headers: { 'Content-Type': 'application/json' }, timeout: 30000 }
//                 );
//                 console.log(`[Poll] Sent ${ipSessions.length} IP session(s) to processor.`);
//             } catch (err) {
//                 console.error('[Poll] Failed to send IP sessions (non-fatal):', err.message);
//             }
//         }


//         // ── Step 2: Read buffered events (DO NOT delete yet — delete only after send)
//         const bufferedEvents = readBuffer();

//         // ── Step 3: Check if there's anything to do
//         const allEvents = [...bufferedEvents, ...freshEvents];
//         if (allEvents.length === 0) {
//             console.log('[Poll] No events this cycle.');
//             return;
//         }

//         // ── Step 4: Enrich fresh UPDATE/DELETE with SQL_UNDO via LogMiner (best-effort)
//         const enriched = await enrichWithUndo(freshEvents);

//         // ── Step 5: Final sanitization — buffered events are already sanitized from
//         //            a previous cycle, but running through sanitize again is idempotent
//         //            and ensures any schema changes are applied.
//         const toSend = sanitizeEvents([...bufferedEvents, ...enriched]);

//         console.log(`[Poll] Total to send: ${toSend.length} (fresh: ${enriched.length}, buffered: ${bufferedEvents.length})`);

//         // ── Step 6: Send to processor
//         const sent = await sendToProcessor(toSend);
//         console.log(`[Poll] Send result: ${sent ? 'SUCCESS' : 'FAILED'}`);

//         if (sent) {
//             // ── Only clear buffer AFTER confirmed send
//             if (bufferedEvents.length > 0) {
//                 clearBuffer();
//             }

//             // ── Advance poll time to cover the fresh events just sent.
//             //    If this cycle was buffer-only (no fresh events), maxPollTime is null
//             //    and we leave poll time unchanged — correct, nothing new was fetched.
//             if (maxPollTime) {
//                 saveLastPollTime(maxPollTime);
//                 console.log(`[Poll] Poll time advanced to ${maxPollTime}`);
//             } else if (bufferedEvents.length > 0 && freshEvents.length === 0) {
//                 console.log('[Poll] Buffer-only cycle — poll time unchanged (no new UAT events fetched).');
//             }
//         } else {
//             // ── Send failed — buffer fresh events.
//             //    Buffered events stay on disk (not deleted), so DON'T re-add them.
//             //    Only write freshEvents to buffer to avoid accumulating duplicates.
//             if (freshEvents.length > 0) {
//                 bufferEvents(sanitizeEvents(enriched));
//             }
//             console.warn('[Poll] Processor unreachable. Fresh events buffered. Poll time NOT advanced — will retry.');
//         }

//     } catch (err) {
//         console.error('[Poll] Unexpected error in poll cycle:', err.message);
//     }
// }

// // ─── MAIN ─────────────────────────────────────────────────────────────────────

// async function main() {
//     console.log('===========================================');
//     console.log('   DBGuard — Collector Service v2');
//     console.log('===========================================');
//     console.log(`Poll interval : ${POLL_INTERVAL / 1000}s`);
//     console.log(`Processor URL : ${PROCESSOR_URL}`);
//     console.log(`Buffer file   : ${BUFFER_FILE}`);
//     console.log('Collection    : Full-DB (Option B) — all schemas');
//     console.log('===========================================\n');

//     // Run immediately on start
//     await poll();

//     // Then run on interval
//     setInterval(async () => {
//         await poll();
//     }, POLL_INTERVAL);
// }

// main().catch(err => {
//     console.error('[FATAL] Collector crashed:', err.message);
//     process.exit(1);
// });



// /opt/dbguard/index.js
// Phase 1c — Rewritten:
//   - Single source: Unified Audit Trail only (no three-way merge)
//   - ENTRY_ID advanced ONLY after successful send to processor
//   - Local file buffer for events when processor is down (no silent loss)
//   - LogMiner used only for SQL_UNDO enrichment on UPDATE/DELETE
//   - adump_reader removed (covered by SYSTEM audit policy)

const axios = require('axios');
const fs = require('fs');
const path = require('path');
const { collectIPSessions } = require('./ip_fetcher');

require('dotenv').config();

const { collectAuditEvents, saveLastPollTime } = require('./audit_fetcher');
const { fetchUndoForEvents } = require('./collector');

const POLL_INTERVAL = parseInt(process.env.POLL_INTERVAL || '10') * 1000;
const PROCESSOR_URL = process.env.PROCESSOR_URL;
const BUFFER_FILE = process.env.BUFFER_FILE || '/opt/dbguard/event_buffer.jsonl';

// ─── LOCAL BUFFER ─────────────────────────────────────────────────────────────

function bufferEvents(events) {
    try {
        const lines = events.map(e => JSON.stringify(e)).join('\n') + '\n';
        fs.appendFileSync(BUFFER_FILE, lines);
        console.log(`[Buffer] Wrote ${events.length} event(s) to local buffer.`);
    } catch (e) {
        console.error('[Buffer] Failed to write to buffer file:', e.message);
    }
}

function readBuffer() {
    try {
        if (!fs.existsSync(BUFFER_FILE)) return [];
        const content = fs.readFileSync(BUFFER_FILE, 'utf8').trim();
        if (!content) return [];
        const events = content.split('\n')
            .filter(l => l.trim())
            .map(l => {
                try { return JSON.parse(l); } catch (e) { return null; }
            })
            .filter(Boolean);
        console.log(`[Buffer] Read ${events.length} buffered event(s) for replay.`);
        return events;
    } catch (e) {
        console.error('[Buffer] Failed to read buffer file:', e.message);
        return [];
    }
}

function clearBuffer() {
    try {
        if (fs.existsSync(BUFFER_FILE)) {
            fs.unlinkSync(BUFFER_FILE);
            console.log('[Buffer] Cleared after successful send.');
        }
    } catch (e) {
        console.error('[Buffer] Failed to clear buffer file:', e.message);
    }
}

// ─── UNDO ENRICHMENT ──────────────────────────────────────────────────────────

async function enrichWithUndo(events) {
    try {
        const undoMap = await fetchUndoForEvents(events);
        console.log('[Enrichment] undoMap keys:', [...undoMap.keys()]);
        console.log('[Enrichment] Expected keys:', events
            .filter(e => ['UPDATE', 'DELETE'].includes(e.operation))
            .map(e => `${e.object_schema}|${e.object_name}|${e.scn}`)
        );
        if (undoMap.size === 0) return events;

        // return events.map(e => {
        //     if (['UPDATE', 'DELETE'].includes(e.operation) && e.scn) {
        //         const key = `${e.object_schema}|${e.object_name}|${e.scn}`;
        //         const undo = undoMap.get(key);
        //         if (undo) return { ...e, sql_undo: undo };
        //     }
        //     return e;
        // });
        console.log('[Enrichment] undoMap keys:', [...undoMap.keys()]);
        console.log('[Enrichment] undoMap sizes:', [...undoMap.entries()].map(([k, v]) => `${k} → ${v.length} undo(s)`));

        return events.map(e => {
            if (['UPDATE', 'DELETE'].includes(e.operation) && e.scn) {
                const key = `${e.object_schema}|${e.object_name}|${e.scn}`;
                const undoList = undoMap.get(key);
                if (undoList && undoList.length > 0) {
                    return { ...e, sql_undo: undoList.shift() }; // FIFO — preserves statement order
                }
            }
            return e;
        });
    } catch (err) {
        console.error('[Enrichment] UNDO enrichment failed (non-fatal):', err.message);
        return events;
    }
}

// ─── SANITIZE ─────────────────────────────────────────────────────────────────

function sanitizeEvents(events) {
    // FIX: only warn if sql_undo is actually missing
    for (const e of events) {
        if (e.operation === 'DELETE' || e.operation === 'UPDATE') {
            if (!e.sql_undo) {
                console.warn(`[Sanitize] WARNING: ${e.operation} event without SQL_UNDO — entry_id: ${e.entry_id}, table: ${e.object_name}, scn: ${e.scn}`);
            }
        }
    }

    return events.map(e => ({
        entry_id: e.entry_id || null,
        source: e.source || 'UNIFIED_AUDIT',
        event_category: e.event_category || 'OTHER',
        event_time: e.event_time ? new Date(e.event_time).toISOString() : new Date().toISOString(),
        operation: e.operation || null,
        schema_name: e.object_schema || null,
        table_name: e.object_name || null,
        object_type: e.object_type || null,
        db_user: e.db_user || null,
        os_user: e.os_user || null,
        client_host: e.client_host || null,
        client_program: e.client_program || null,
        client_identifier: e.client_identifier || null,
        proxy_user: e.proxy_user || null,
        auth_type: e.auth_type || null,
        sql_text: e.sql_text ? String(e.sql_text).replace(/\u0000/g, '').trim() : null,
        sql_redo: e.sql_text ? String(e.sql_text).replace(/\u0000/g, '').trim() : null,
        sql_undo: e.sql_undo ? String(e.sql_undo) : null,
        sql_binds: e.sql_binds ? String(e.sql_binds) : null,
        return_code: e.return_code ?? 0,
        event_status: e.event_status || 'UNKNOWN',
        audit_policies: e.audit_policies || null,
        fga_policy_name: e.fga_policy_name || null,
        session_id: e.session_id ? String(e.session_id) : null,
        scn: e.scn || null,
        system_privilege: e.system_privilege || null,
        object_privileges: e.object_privileges || null,
        is_sensitive: e.is_sensitive || 0,
        global_user_id: e.global_user_id || null
    }));
}

// ─── SEND TO PROCESSOR ────────────────────────────────────────────────────────

async function sendToProcessor(events) {
    try {
        const response = await axios.post(
            PROCESSOR_URL,
            { events },
            {
                headers: { 'Content-Type': 'application/json' },
                timeout: 300000
            }
        );

        if (response.status !== 200) {
            throw new Error(`Unexpected status: ${response.status}`);
        }

        console.log(`[Sender] Sent ${events.length} event(s). Processor status: ${response.status}`);
        return true;

    } catch (err) {
        console.error('[Sender] Failed to reach processor:', err.message);
        return false;
    }
}

// ─── POLL ─────────────────────────────────────────────────────────────────────
// FIX: isPolling lock prevents concurrent cycles when a poll takes longer
//      than POLL_INTERVAL (e.g. LogMiner is slow or processor is busy).
//      Without this, setInterval fires a new poll while the previous one is
//      still awaiting — both read the same lastPollTime from disk before either
//      saves the new value, causing duplicate event sends.

let isPolling = false;

async function poll() {
    if (isPolling) {
        console.log('[Poll] Previous cycle still running — skipping this tick.');
        return;
    }
    isPolling = true;

    console.log(`\n[Poll] ── Cycle start: ${new Date().toISOString()} ──`);

    try {
        // ── Step 1a: Fetch new audit events from UAT
        const fetchResult = await collectAuditEvents();
        const { events: freshEvents = [], maxPollTime } = fetchResult || {};

        // ── Step 1b: Fetch IP session records from trigger staging table
        const ipSessions = await collectIPSessions();
        if (ipSessions.length > 0) {
            try {
                await axios.post(
                    `${PROCESSOR_URL.replace('/ingest', '')}/dashboard/ingest-ip-sessions`,
                    { sessions: ipSessions },
                    { headers: { 'Content-Type': 'application/json' }, timeout: 30000 }
                );
                console.log(`[Poll] Sent ${ipSessions.length} IP session(s) to processor.`);
            } catch (err) {
                console.error('[Poll] Failed to send IP sessions (non-fatal):', err.message);
            }
        }

        // ── Step 2: Read buffered events (DO NOT delete yet — delete only after send)
        const bufferedEvents = readBuffer();

        // ── Step 3: Check if there's anything to do
        const allEvents = [...bufferedEvents, ...freshEvents];
        if (allEvents.length === 0) {
            console.log('[Poll] No events this cycle.');
            return;
        }

        // ── Step 4: Enrich fresh UPDATE/DELETE with SQL_UNDO via LogMiner (best-effort)
        const enriched = await enrichWithUndo(freshEvents);

        // ── Step 5: Final sanitization
        const toSend = sanitizeEvents([...bufferedEvents, ...enriched]);

        console.log(`[Poll] Total to send: ${toSend.length} (fresh: ${enriched.length}, buffered: ${bufferedEvents.length})`);

        // ── Step 6: Send to processor
        const sent = await sendToProcessor(toSend);
        console.log(`[Poll] Send result: ${sent ? 'SUCCESS' : 'FAILED'}`);

        if (sent) {
            if (bufferedEvents.length > 0) {
                clearBuffer();
            }

            if (maxPollTime) {
                saveLastPollTime(maxPollTime);
                console.log(`[Poll] Poll time advanced to ${maxPollTime}`);
            } else if (bufferedEvents.length > 0 && freshEvents.length === 0) {
                console.log('[Poll] Buffer-only cycle — poll time unchanged (no new UAT events fetched).');
            }
        } else {
            if (freshEvents.length > 0) {
                bufferEvents(sanitizeEvents(enriched));
            }
            console.warn('[Poll] Processor unreachable. Fresh events buffered. Poll time NOT advanced — will retry.');
        }

    } catch (err) {
        console.error('[Poll] Unexpected error in poll cycle:', err.message);
    } finally {
        isPolling = false;  // always release lock, even on error
    }
}

// ─── MAIN ─────────────────────────────────────────────────────────────────────

async function main() {
    console.log('===========================================');
    console.log('   DBGuard — Collector Service v2');
    console.log('===========================================');
    console.log(`Poll interval : ${POLL_INTERVAL / 1000}s`);
    console.log(`Processor URL : ${PROCESSOR_URL}`);
    console.log(`Buffer file   : ${BUFFER_FILE}`);
    console.log('Collection    : Full-DB (Option B) — all schemas');
    console.log('===========================================\n');

    await poll();

    setInterval(async () => {
        await poll();
    }, POLL_INTERVAL);
}

main().catch(err => {
    console.error('[FATAL] Collector crashed:', err.message);
    process.exit(1);
});