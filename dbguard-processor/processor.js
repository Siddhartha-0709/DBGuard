// /opt/dbguard-processor/processor.js

const { v4: uuidv4 } = require('uuid');
const oracledb = require('oracledb');
const { getConnection } = require('./db');
const { aggregate } = require('./aggregator');
const { analyzeWithAI } = require('./ai');
const {
    loadSensitiveRegistry,
    refreshRegistryIfStale,
    autoDetectAndRegister,
    checkEventSensitivity
} = require('./sensitivity');
const { applyRules, shouldSendToAI, isAfterHours } = require('./rules');

let sourceConn = null;

async function getSourceConn() {
    if (sourceConn) {
        try {
            await sourceConn.execute('SELECT 1 FROM DUAL');
            return sourceConn;
        } catch (e) {
            sourceConn = null;
        }
    }
    sourceConn = await oracledb.getConnection({
        user: process.env.DB_USER,
        password: process.env.DB_PASSWORD,
        connectString: process.env.DB_CONNECT_STRING
    });
    return sourceConn;
}

// ─── COLUMN CHANGE PARSER ─────────────────────────────────────────────────────

function parseColumnChanges(operation, sqlRedo, sqlUndo) {
    try {
        if (!sqlRedo) return null;

        function tokenizeValues(str) {
            const tokens = [];
            let i = 0;
            while (i < str.length) {
                if (str[i] === ' ' || str[i] === ',') { i++; continue; }
                if (str[i] === "'") {
                    let val = '';
                    i++;
                    while (i < str.length) {
                        if (str[i] === "'" && str[i + 1] === "'") {
                            val += "'"; i += 2;
                        } else if (str[i] === "'") {
                            i++; break;
                        } else {
                            val += str[i++];
                        }
                    }
                    tokens.push(val);
                } else if (str.toUpperCase().startsWith('NULL', i)) {
                    tokens.push(null);
                    i += 4;
                } else {
                    let val = '';
                    while (i < str.length && str[i] !== ',' && str[i] !== ')') {
                        val += str[i++];
                    }
                    tokens.push(val.trim());
                }
            }
            return tokens;
        }

        function parseSetClause(setStr) {
            const pairs = {};
            const regex = /"?(\w+)"?\s*=\s*(?:'((?:[^']*(?:''[^']*)*))' | (NULL) | (\S+))/gi;
            let match;
            while ((match = regex.exec(setStr)) !== null) {
                const colName = match[1].toUpperCase();
                if (match[2] !== undefined) {
                    pairs[colName] = match[2].replace(/''/g, "'");
                } else if (match[3] !== undefined) {
                    pairs[colName] = null;
                } else {
                    pairs[colName] = match[4];
                }
            }
            return pairs;
        }

        if (operation === 'UPDATE') {
            const redoSetMatch = sqlRedo.match(/set\s+(.+?)\s+where\s+/i);
            if (!redoSetMatch) return null;
            const undoSetMatch = sqlUndo ? sqlUndo.match(/set\s+(.+?)\s+where\s+/i) : null;
            const newValues = parseSetClause(redoSetMatch[1]);
            const oldValues = undoSetMatch ? parseSetClause(undoSetMatch[1]) : {};
            const changes = Object.keys(newValues).map(col => ({
                column: col,
                old_value: oldValues[col] !== undefined ? oldValues[col] : null,
                new_value: newValues[col]
            }));
            return changes.length > 0 ? JSON.stringify({ changes }) : null;
        }

        if (operation === 'INSERT') {
            const insertMatch = sqlRedo.match(
                /insert\s+into\s+"?\w+"?\."?\w+"?\s*\(([^)]+)\)\s+values\s*\((.+)\)\s*$/i
            );
            if (!insertMatch) return null;
            const columns = insertMatch[1].split(',')
                .map(c => c.trim().replace(/"/g, '').toUpperCase());
            const values = tokenizeValues(insertMatch[2]);
            const changes = columns.map((col, i) => ({
                column: col,
                old_value: null,
                new_value: values[i] !== undefined ? values[i] : null
            }));
            return JSON.stringify({ changes });
        }

        if (operation === 'DELETE') {
            const whereMatch = sqlRedo.match(/where\s+(.+)$/i);
            if (!whereMatch) return null;
            const pairs = parseSetClause(whereMatch[1]);
            const changes = Object.keys(pairs).map(col => ({
                column: col,
                old_value: pairs[col],
                new_value: null
            }));
            return changes.length > 0 ? JSON.stringify({ changes }) : null;
        }

    } catch (e) {
        return null;
    }
    return null;
}

// ─── SESSION RISK SCORING ─────────────────────────────────────────────────────

async function scoreSession(conn, event, sensitivityInfo) {
    if (!event.session_id) return;

    try {
        const result = await conn.execute(
            `SELECT TOTAL_DML, TOTAL_DDL, TOTAL_SELECTS, TOTAL_FAILURES,
                    TOTAL_PRIVILEGE_OPS, TOTAL_EVENTS, LOGON_TIME
             FROM DBGUARD_SESSIONS
             WHERE SESSION_ID = :sid`,
            { sid: event.session_id },
            { outFormat: oracledb.OUT_FORMAT_OBJECT }
        );

        if (result.rows.length === 0) return;
        const s = result.rows[0];

        let risk = 0;

        if (s.TOTAL_EVENTS > 0) {
            const failRate = s.TOTAL_FAILURES / s.TOTAL_EVENTS;
            if (failRate > 0.5) risk += 25;
            else if (failRate > 0.2) risk += 10;
        }

        if (s.TOTAL_PRIVILEGE_OPS >= 5) risk += 20;
        else if (s.TOTAL_PRIVILEGE_OPS >= 1) risk += 10;

        if (s.TOTAL_DDL >= 10) risk += 20;
        else if (s.TOTAL_DDL >= 3) risk += 10;

        if (s.TOTAL_SELECTS >= 100) risk += 20;
        else if (s.TOTAL_SELECTS >= 20) risk += 10;

        if (sensitivityInfo.is_sensitive === 1) {
            risk += sensitivityInfo.sensitivity_level === 'CRITICAL' ? 15 : 8;
        }

        if (event.event_time && isAfterHours(event.event_time)) risk += 10;
        if (event.proxy_user) risk += 10;
        if (event.event_category === 'AUTH_FAILURE') risk += 15;

        risk = Math.min(risk, 100);
        const isSuspicious = risk >= 70 ? 1 : 0;

        await conn.execute(
            `UPDATE DBGUARD_SESSIONS
             SET SESSION_RISK  = :risk,
                 IS_SUSPICIOUS = :suspicious
             WHERE SESSION_ID  = :sid`,
            { risk, suspicious: isSuspicious, sid: event.session_id }
        );

    } catch (err) {
        console.error('[Processor] Session risk scoring error:', err.message);
    }
}

// ─── SESSION UPSERT ───────────────────────────────────────────────────────────

async function upsertSession(conn, event) {
    if (!event.session_id) return;

    try {
        // AUTH_FAILURE — failed logins have no real Oracle session
        // Create/update a minimal tracking record for brute-force detection
        if (event.event_category === 'AUTH_FAILURE') {
            console.log(`[Processor] Processing AUTH_FAILURE event for session ${event.session_id}`);
            await conn.execute(
                `MERGE INTO DBGUARD_SESSIONS S
                 USING (SELECT :session_id AS SID FROM DUAL) D
                 ON (S.SESSION_ID = D.SID)
                 WHEN NOT MATCHED THEN
                     INSERT (SESSION_ID, DB_USER, CLIENT_HOST, CLIENT_PROGRAM,
                             OS_USER, AUTH_TYPE, LOGON_TIME, LAST_SEEN,
                             TOTAL_EVENTS, TOTAL_FAILURES)
                     VALUES (:session_id, :db_user, :client_host, :client_program,
                             :os_user, :auth_type, :event_time, :event_time, 1, 1)
                 WHEN MATCHED THEN
                     UPDATE SET TOTAL_FAILURES = TOTAL_FAILURES + 1,
                                TOTAL_EVENTS   = TOTAL_EVENTS + 1,
                                LAST_SEEN      = :event_time`,
                {
                    session_id: event.session_id,
                    db_user: event.db_user || null,
                    client_host: event.client_host || null,
                    client_program: event.client_program || null,
                    os_user: event.os_user || null,
                    auth_type: event.auth_type || null,
                    event_time: event.event_time ? new Date(event.event_time) : new Date()
                }
            );
            return;
        }

        if (event.event_category === 'SESSION' && event.operation === 'LOGON') {
            console.log(`[Processor] Processing LOGON event for session ${event.session_id}`);
            await conn.execute(
                `MERGE INTO DBGUARD_SESSIONS S
                 USING (SELECT :session_id AS SID FROM DUAL) D
                 ON (S.SESSION_ID = D.SID)
                 WHEN NOT MATCHED THEN
                     INSERT (SESSION_ID, DB_USER, CLIENT_HOST, CLIENT_PROGRAM,
                             OS_USER, AUTH_TYPE, LOGON_TIME, LAST_SEEN,
                             TOTAL_EVENTS)
                     VALUES (:session_id, :db_user, :client_host, :client_program,
                             :os_user, :auth_type, :event_time, :event_time, 1)
                 WHEN MATCHED THEN
                     UPDATE SET LAST_SEEN     = :event_time,
                                TOTAL_EVENTS  = TOTAL_EVENTS + 1`,
                {
                    session_id: event.session_id,
                    db_user: event.db_user || null,
                    client_host: event.client_host || null,
                    client_program: event.client_program || null,
                    os_user: event.os_user || null,
                    auth_type: event.auth_type || null,
                    event_time: event.event_time ? new Date(event.event_time) : new Date()
                }
            );
            return;
        }

        if (event.event_category === 'SESSION' && event.operation === 'LOGOFF') {
            console.log(`[Processor] Processing LOGOFF event for session ${event.session_id}`);
            await conn.execute(
                `MERGE INTO DBGUARD_SESSIONS S
                    USING (SELECT :session_id AS SID FROM DUAL) D
                    ON (S.SESSION_ID = D.SID)
                    WHEN NOT MATCHED THEN
                        INSERT (SESSION_ID, DB_USER, CLIENT_HOST, CLIENT_PROGRAM,
                                OS_USER, AUTH_TYPE, LOGON_TIME, LOGOFF_TIME,
                                LAST_SEEN, TOTAL_EVENTS)
                        VALUES (:session_id, :db_user, :client_host, :client_program,
                                :os_user, :auth_type, :event_time, :event_time,
                                :event_time, 1)
                    WHEN MATCHED THEN
                    UPDATE SET LOGOFF_TIME  = :event_time,
                        LAST_SEEN    = :event_time,
                        TOTAL_EVENTS = TOTAL_EVENTS + 1`,
                {
                    session_id: event.session_id,
                    db_user: event.db_user || null,
                    client_host: event.client_host || null,
                    client_program: event.client_program || null,
                    os_user: event.os_user || null,
                    auth_type: event.auth_type || null,
                    event_time: event.event_time ? new Date(event.event_time) : new Date()
                }
            );
            return;
        }

        console.log(`[Processor] Processing event for session ${event.session_id}`);
        // All other event categories — increment counters
        const counterCol = {
            DML: 'TOTAL_DML',
            DDL: 'TOTAL_DDL',
            DATA_ACCESS: 'TOTAL_SELECTS',
            PRIVILEGE: 'TOTAL_PRIVILEGE_OPS',
            SYSTEM: 'TOTAL_PRIVILEGE_OPS'
        }[event.event_category] || null;

        const failureInc = event.event_status === 'FAILURE' ? 1 : 0;

        if (counterCol) {
            await conn.execute(
                `UPDATE DBGUARD_SESSIONS
                 SET TOTAL_EVENTS   = TOTAL_EVENTS + 1,
                     ${counterCol}  = ${counterCol} + 1,
                     TOTAL_FAILURES = TOTAL_FAILURES + :fail_inc,
                     LAST_SEEN      = :event_time
                 WHERE SESSION_ID   = :session_id`,
                {
                    fail_inc: failureInc,
                    event_time: event.event_time ? new Date(event.event_time) : new Date(),
                    session_id: event.session_id
                }
            );
        } else {
            await conn.execute(
                `UPDATE DBGUARD_SESSIONS
                 SET TOTAL_EVENTS   = TOTAL_EVENTS + 1,
                     TOTAL_FAILURES = TOTAL_FAILURES + :fail_inc,
                     LAST_SEEN      = :event_time
                 WHERE SESSION_ID   = :session_id`,
                {
                    fail_inc: failureInc,
                    event_time: event.event_time ? new Date(event.event_time) : new Date(),
                    session_id: event.session_id
                }
            );
        }

    } catch (err) {
        console.error('[Processor] Session upsert error:', err.message);
    }
}

// ─── INSERT EVENT ─────────────────────────────────────────────────────────────

async function insertEvent(conn, event, eventId, sensitivityInfo) {
    const columnChanges = parseColumnChanges(
        event.operation,
        event.sql_redo || event.sql_text,
        event.sql_undo
    );

    await conn.execute(
        `INSERT INTO DBGUARD_EVENTS (
            EVENT_ID,           ENTRY_ID,           SOURCE,
            EVENT_CATEGORY,     EVENT_TIME,         OPERATION,
            SCHEMA_NAME,        TABLE_NAME,         OBJECT_TYPE,
            DB_USER,            OS_USER,            CLIENT_IP,
            CLIENT_HOST,        CLIENT_PROGRAM,     CLIENT_IDENTIFIER,
            PROXY_USER,         AUTH_TYPE,          GLOBAL_USER_ID,
            EVENT_STATUS,       RETURN_CODE,
            SQL_REDO,           SQL_UNDO,           SQL_TEXT,
            SQL_BINDS,          AUDIT_POLICIES,     FGA_POLICY_NAME,
            SESSION_ID,         SCN,
            SYSTEM_PRIVILEGE,   OBJECT_PRIVILEGES,
            COLUMN_CHANGES,
            IS_SENSITIVE,       SENSITIVITY_LEVEL,  SENSITIVITY_REASON,
            IS_REPEATED,        REPEAT_COUNT,
            COLLECTED_AT
        ) VALUES (
            :event_id,          :entry_id,          :source,
            :event_category,    :event_time,        :operation,
            :schema_name,       :table_name,        :object_type,
            :db_user,           :os_user,           :client_ip,
            :client_host,       :client_program,    :client_identifier,
            :proxy_user,        :auth_type,         :global_user_id,
            :event_status,      :return_code,
            :sql_redo,          :sql_undo,          :sql_text,
            :sql_binds,         :audit_policies,    :fga_policy_name,
            :session_id,        :scn,
            :system_privilege,  :object_privileges,
            :column_changes,
            :is_sensitive,      :sensitivity_level, :sensitivity_reason,
            :is_repeated,       :repeat_count,
            SYSTIMESTAMP
        )`,
        {
            event_id: eventId,
            entry_id: event.entry_id || null,
            source: event.source || 'UNIFIED_AUDIT',
            event_category: event.event_category || 'OTHER',
            event_time: event.event_time ? new Date(event.event_time) : new Date(),
            operation: event.operation || null,
            schema_name: event.schema_name || null,
            table_name: event.table_name || null,
            object_type: event.object_type || null,
            db_user: event.db_user || null,
            os_user: event.os_user || null,
            client_ip: event.client_ip || null,
            client_host: event.client_host || null,
            client_program: event.client_program || null,
            client_identifier: event.client_identifier || null,
            proxy_user: event.proxy_user || null,
            auth_type: event.auth_type || null,
            global_user_id: event.global_user_id || null,
            event_status: event.event_status || null,
            return_code: event.return_code ?? 0,
            sql_redo: event.sql_redo ? String(event.sql_redo).replace(/\u0000/g, '').trim() : null,
            sql_undo: event.sql_undo ? String(event.sql_undo).replace(/\u0000/g, '').trim() : null,
            sql_text: event.sql_text ? String(event.sql_text).replace(/\u0000/g, '').trim() : null,
            sql_binds: event.sql_binds ? String(event.sql_binds) : null,
            audit_policies: event.audit_policies || null,
            fga_policy_name: event.fga_policy_name || null,
            session_id: event.session_id ? String(event.session_id) : null,
            scn: event.scn || null,
            system_privilege: event.system_privilege || null,
            object_privileges: event.object_privileges || null,
            column_changes: columnChanges,
            is_sensitive: sensitivityInfo.is_sensitive,
            sensitivity_level: sensitivityInfo.sensitivity_level || null,
            sensitivity_reason: sensitivityInfo.sensitivity_reason || null,
            is_repeated: event.is_repeated ? 1 : 0,
            repeat_count: event.repeat_count || 1
        }
    );
}

// ─── INSERT RULE HIT ──────────────────────────────────────────────────────────

async function insertRuleHit(conn, eventId, hit, passedToAI) {
    await conn.execute(
        `INSERT INTO DBGUARD_RULE_HITS
            (HIT_ID, EVENT_ID, RULE_NAME, RULE_CATEGORY, SEVERITY, MATCHED_AT, PASSED_TO_AI)
         VALUES
            (:hit_id, :event_id, :rule_name, :rule_category, :severity, SYSTIMESTAMP, :passed_to_ai)`,
        {
            hit_id: uuidv4(),
            event_id: eventId,
            rule_name: hit.rule_name,
            rule_category: hit.rule_category,
            severity: hit.severity,
            passed_to_ai: passedToAI ? 1 : 0
        }
    );
}

// ─── INSERT ALERT ─────────────────────────────────────────────────────────────

async function insertAlert(conn, eventId, ruleResult, aiResult) {
    await conn.execute(
        `INSERT INTO DBGUARD_ALERTS
            (ALERT_ID, EVENT_ID, SEVERITY, SEVERITY_SCORE,
             RULE_TRIGGERED, AI_NARRATIVE, ALERT_TIME)
         VALUES
            (:alert_id, :event_id, :severity, :severity_score,
             :rule_triggered, :ai_narrative, SYSTIMESTAMP)`,
        {
            alert_id: uuidv4(),
            event_id: eventId,
            severity: aiResult.severity,
            severity_score: aiResult.severity_score,
            rule_triggered: ruleResult.top_rule,
            ai_narrative: `${aiResult.narrative} | Action: ${aiResult.recommended_action}`
        }
    );
}

// ─── MAIN PROCESS FUNCTION ────────────────────────────────────────────────────

const INTERNAL_USERS = new Set([
    'C##DBGUARD', 'DB_GUARD', 'DBGUARD_AUDIT',
    'DBSNMP', 'OUTLN', 'APPQOSSYS', 'AUDSYS'
]);

async function processEvents(rawEvents, isCatchup = false) {
    if (!rawEvents || rawEvents.length === 0) {
        return { processed: 0, failed: 0 };
    }

    console.log(`[Processor] Received ${rawEvents.length} raw event(s).`);

    const aggregated = aggregate(rawEvents);
    const events = aggregated.filter(e => !INTERNAL_USERS.has(e.db_user));
    console.log(`[Processor] After filter: ${events.length} event(s).`);

    let conn;
    let processed = 0;
    let failed = 0;

    try {
        conn = await getConnection();

        await refreshRegistryIfStale(conn);

        let srcConn = null;
        try { srcConn = await getSourceConn(); } catch (e) {
            console.warn('[Processor] Source DB unavailable for auto-detection:', e.message);
        }

        for (const event of events) {
            const eventId = uuidv4();

            console.log(`[Processor] Processing event ${eventId} — ` +
                `${event.operation} on ${event.table_name} by ${event.db_user} at ${event.event_time}` +
                `${event.is_repeated ? ` (repeated ${event.repeat_count}x)` : ''}`
            );

            try {
                // Auto-detect sensitive tables
                if (srcConn && event.schema_name && event.table_name &&
                    ['DML', 'DDL', 'DATA_ACCESS'].includes(event.event_category)) {
                    await autoDetectAndRegister(
                        event.schema_name, event.table_name, srcConn, conn
                    );
                }

                // Sensitivity check
                const sensitivityInfo = checkEventSensitivity(event);

                // Insert event — commit immediately
                await insertEvent(conn, event, eventId, sensitivityInfo);
                await conn.commit();

                // Session tracking — separate transaction, non-fatal
                // Session tracking — separate transaction, non-fatal
                try {
                    await upsertSession(conn, event);
                    await conn.commit(); // commit upsert before scoring — required for ATP parallel mode
                    await scoreSession(conn, event, sensitivityInfo);
                    await conn.commit();
                } catch (sessionErr) {
                    console.error('[Processor] Session tracking error (non-fatal):', sessionErr.message);
                    try { await conn.rollback(); } catch (e) { }
                }
                // Rule engine
                const ruleResult = applyRules(event, sensitivityInfo);
                if (ruleResult) {
                    const passedToAI = shouldSendToAI(ruleResult);
                    for (const hit of ruleResult.hits) {
                        await insertRuleHit(conn, eventId, hit, passedToAI);
                    }
                    if (passedToAI && !event.is_repeated && !isCatchup) {
                        console.log(`[Processor] Sending event ${eventId} to AI (rule: ${ruleResult.top_rule})`);
                        const aiResult = await analyzeWithAI(event, ruleResult);
                        await insertAlert(conn, eventId, ruleResult, aiResult);
                    } else if (passedToAI) {
                        await insertAlert(conn, eventId, ruleResult, {
                            severity: ruleResult.top_severity,
                            severity_score: severityToScore(ruleResult.top_severity),
                            narrative: isCatchup
                                ? `[Catchup] ${ruleResult.top_description}`
                                : `Repeated event (${event.repeat_count}x): ${ruleResult.top_description}`,
                            recommended_action: 'Review event manually.'
                        });
                    }
                    await conn.commit();
                }

                processed++;

            } catch (eventErr) {
                if (eventErr.message && (
                    eventErr.message.includes('ORA-00001') ||
                    eventErr.message.includes('unique constraint')
                )) {
                    // Duplicates are benign for ALL categories — entry_id already processed.
                    // Never count as failed — this is expected on collector retry/restart.
                    console.log(
                        `[Processor] Duplicate skipped (${event.event_category}): ` +
                        `${event.operation} by ${event.db_user} at ${event.event_time}`
                    );
                    processed++;
                    continue;
                }

                console.error(
                    `[Processor] Error processing event (op: ${event.operation}, ` +
                    `table: ${event.table_name}, user: ${event.db_user}):`,
                    eventErr.message
                );
                try { await conn.rollback(); } catch (e) { }
                failed++;
            }
        }

    } catch (err) {
        console.error('[Processor] DB connection error:', err.message);
        return { processed: 0, failed: rawEvents.length };
    } finally {
        if (conn) {
            try { await conn.close(); } catch (e) { }
        }
    }

    console.log(`[Processor] Complete — processed: ${processed}, failed: ${failed}`);
    return { processed, failed };
}

function severityToScore(severity) {
    return { CRITICAL: 90, HIGH: 70, MEDIUM: 50, LOW: 20 }[severity] || 20;
}

module.exports = { processEvents };