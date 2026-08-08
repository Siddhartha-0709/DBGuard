// /opt/dbguard-processor/aggregator.js
// Phase 1d — Rewritten:
//   CRITICAL FIX: All events are now passed through to DB insertion.
//   Deduplication only MARKS events as repeated — it never drops them.
//   The aggregator's job is AI throttling, not audit suppression.
//
// Previous behaviour (BUG): deduplicated events were silently dropped.
// This meant audit records were lost — unacceptable for an audit product.
//
// New behaviour:
//   - Every event is inserted into DBGUARD_EVENTS
//   - Repeated events get is_repeated=true and repeat_count > 1
//   - The rule engine / AI layer uses is_repeated to throttle duplicate alerts
//   - LOGON/LOGOFF events are NEVER deduplicated (each session is distinct)

const WINDOW_MS = 3000; // 3 second window for repeat detection

// Module-level window — persists across poll cycles within same process lifetime
// On processor restart, window resets (acceptable — duplicate alert at worst, not data loss)
const eventWindow = new Map();

// ─── WINDOW KEY ───────────────────────────────────────────────────────────────
// Keys for repeat detection. These identify "same logical action, same actor".
// Deliberately excludes event_time so rapid-fire same actions are grouped.

function getWindowKey(event) {
    const cat = event.event_category || '';

    if (cat === 'AUTH_FAILURE') {
        // Group rapid-fire failures from same user+host as repeated (brute-force detection).
        // Use entry_id to ensure distinct UAT rows are NOT collapsed — just marked repeated.
        return `AUTH_FAILURE|${event.db_user}|${event.client_host}|${event.entry_id || event.event_time}`;
    }
    if (cat === 'SESSION') {
        // Each LOGON/LOGOFF for a session is a unique audit record.
        // Use entry_id if available (guaranteed unique from UAT).
        // Fall back to session_id + operation + time to avoid cross-session collision.
        return `SESSION|${event.session_id}|${event.operation}|${event.entry_id || event.event_time}`;
    }
    if (['PRIVILEGE', 'SYSTEM'].includes(cat)) {
        return `${cat}|${event.db_user}|${event.operation}`;
    }
    return `${event.db_user}|${event.operation}|${event.table_name}|${event.client_host}`;
}

// ─── CLEANUP ──────────────────────────────────────────────────────────────────

function cleanExpiredWindows() {
    const now = Date.now();
    for (const [key, val] of eventWindow.entries()) {
        if (now - val.first_seen > WINDOW_MS) {
            eventWindow.delete(key);
        }
    }
}

// ─── AGGREGATE ────────────────────────────────────────────────────────────────

function aggregate(events) {
    cleanExpiredWindows();

    const now = Date.now();
    const output = [];         // ALL events go here — no drops
    const seenThisBatch = new Map();

    for (const event of events) {
        const key = getWindowKey(event);

        // ── Check if seen in this batch already
        if (seenThisBatch.has(key)) {
            const existing = seenThisBatch.get(key);
            existing.repeat_count++;
            existing.is_repeated = true;

            // Still output the event — just mark it as repeated
            output.push({
                ...event,
                is_repeated: true,
                repeat_count: existing.repeat_count
            });
            continue;
        }

        // ── Check if seen in a previous window
        if (eventWindow.has(key)) {
            const windowEntry = eventWindow.get(key);
            windowEntry.count++;

            const enriched = {
                ...event,
                is_repeated: true,
                repeat_count: windowEntry.count
            };

            seenThisBatch.set(key, { repeat_count: windowEntry.count, is_repeated: true });
            output.push(enriched);
            continue;
        }

        // ── New event — first occurrence
        const windowEntry = { count: 1, first_seen: now };
        eventWindow.set(key, windowEntry);
        seenThisBatch.set(key, { repeat_count: 1, is_repeated: false });

        output.push({
            ...event,
            is_repeated: false,
            repeat_count: 1
        });
    }

    const repeatedCount = output.filter(e => e.is_repeated).length;
    console.log(
        `[Aggregator] Input: ${events.length} → Output: ${output.length} ` +
        `(${repeatedCount} marked as repeated, 0 dropped)`
    );

    return output;
}

module.exports = { aggregate };