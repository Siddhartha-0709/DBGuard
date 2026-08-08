// /opt/dbguard/audit_fetcher.js
// Phase 1a — Rewritten: ENTRY_ID-based tracking, full-DB collection (Option B),
//            expanded UAT query capturing all event categories.

const oracledb = require('oracledb');
oracledb.fetchAsString = [oracledb.CLOB];

const fs = require('fs');
require('dotenv').config();

const ENTRY_ID_FILE = process.env.ENTRY_ID_FILE || '/opt/dbguard/last_entry_id.json';

// ─── ENTRY_ID PERSISTENCE ─────────────────────────────────────────────────────
// ENTRY_ID is monotonically increasing per PDB. Tracking it eliminates:
//   - lastPollTime drift
//   - timezone-sensitive comparisons
//   - missed events during slow poll cycles
//   - duplicate events on restart (as long as file is intact)

function getLastEntryId() {
    try {
        if (fs.existsSync(ENTRY_ID_FILE)) {
            const data = JSON.parse(fs.readFileSync(ENTRY_ID_FILE, 'utf8'));
            const id = parseInt(data.last_entry_id, 10);
            if (!isNaN(id)) return id;
        }
    } catch (e) {
        console.error('[AuditFetcher] Error reading ENTRY_ID file:', e.message);
    }
    return 0; // Start from beginning if no state — will be bounded by bootstrap below
}

function saveLastEntryId(entryId) {
    try {
        fs.writeFileSync(
            ENTRY_ID_FILE,
            JSON.stringify({
                last_entry_id: entryId,
                updated_at: new Date().toISOString()
            })
        );
    } catch (e) {
        console.error('[AuditFetcher] Error saving ENTRY_ID file:', e.message);
    }
}

// ─── EVENT CLASSIFICATION ─────────────────────────────────────────────────────
// Classifies each UAT row into a canonical event_category.
// This is processor-side filtering — we collect everything, categorize here.

const DDL_ACTIONS = new Set([
    'CREATE TABLE', 'DROP TABLE', 'ALTER TABLE', 'TRUNCATE TABLE',
    'CREATE INDEX', 'DROP INDEX', 'ALTER INDEX',
    'CREATE VIEW', 'DROP VIEW',
    'CREATE PROCEDURE', 'DROP PROCEDURE', 'ALTER PROCEDURE',
    'CREATE FUNCTION', 'DROP FUNCTION', 'ALTER FUNCTION',
    'CREATE PACKAGE', 'DROP PACKAGE', 'ALTER PACKAGE',
    'CREATE PACKAGE BODY', 'DROP PACKAGE BODY',
    'CREATE TRIGGER', 'DROP TRIGGER', 'ALTER TRIGGER',
    'CREATE SEQUENCE', 'DROP SEQUENCE', 'ALTER SEQUENCE',
    'CREATE SYNONYM', 'DROP SYNONYM',
    'CREATE TYPE', 'DROP TYPE', 'ALTER TYPE',
    'CREATE DATABASE LINK', 'DROP DATABASE LINK',
    'CREATE MATERIALIZED VIEW', 'DROP MATERIALIZED VIEW',
    'CREATE DIRECTORY', 'DROP DIRECTORY',
    'COMMENT'
]);

const PRIVILEGE_ACTIONS = new Set([
    'CREATE USER', 'DROP USER', 'ALTER USER',
    'GRANT', 'REVOKE',
    'CREATE ROLE', 'DROP ROLE', 'ALTER ROLE',
    'SET ROLE'
]);

const SYSTEM_ACTIONS = new Set([
    'ALTER SYSTEM', 'ALTER DATABASE',
    'AUDIT', 'NOAUDIT',
    'CREATE PROFILE', 'DROP PROFILE', 'ALTER PROFILE',
    'STARTUP', 'SHUTDOWN',
    'PURGE DBA_RECYCLEBIN', 'FLASHBACK DATABASE',
    'CREATE TABLESPACE', 'DROP TABLESPACE', 'ALTER TABLESPACE'
]);

function classifyEvent(row) {
    const action = (row.ACTION_NAME || '').toUpperCase().trim();
    const returnCode = row.RETURN_CODE ?? 0;

    // LOGON failures are distinct from normal LOGON — flag separately
    if (action === 'LOGON' && returnCode !== 0) return 'AUTH_FAILURE';
    if (action === 'LOGON') return 'SESSION';
    if (action === 'LOGOFF') return 'SESSION';

    if (['INSERT', 'UPDATE', 'DELETE', 'MERGE'].includes(action)) return 'DML';

    // SELECT captured via FGA — FGA_POLICY_NAME will be populated
    if (action === 'SELECT' || row.FGA_POLICY_NAME) return 'DATA_ACCESS';

    if (DDL_ACTIONS.has(action)) return 'DDL';
    if (PRIVILEGE_ACTIONS.has(action)) return 'PRIVILEGE';
    if (SYSTEM_ACTIONS.has(action)) return 'SYSTEM';

    // Anything involving SYS objects or direct dictionary access
    if (row.OBJECT_SCHEMA === 'SYS' || row.OBJECT_SCHEMA === 'SYSTEM') return 'SYSTEM';
    if (row.AUDIT_TYPE === 'Standard' && !row.ACTION_NAME) return 'OTHER';

    return 'OTHER';
}


//  


const POLL_TIME_FILE = process.env.POLL_TIME_FILE || '/opt/dbguard/last_poll_time.json';

function getLastPollTime() {
    try {
        if (fs.existsSync(POLL_TIME_FILE)) {
            const data = JSON.parse(fs.readFileSync(POLL_TIME_FILE, 'utf8'));
            if (data.last_poll_time) return new Date(data.last_poll_time);
        }
    } catch (e) {
        console.error('[AuditFetcher] Error reading poll time file:', e.message);
    }
    // First run — go back 1 minute
    return new Date(Date.now() - 60000);
}

function saveLastPollTime(timestamp) {
    try {
        fs.writeFileSync(POLL_TIME_FILE, JSON.stringify({
            last_poll_time: timestamp,
            updated_at: new Date().toISOString()
        }));
        console.log(`[AuditFetcher] Saved last poll time: ${timestamp}`);
    } catch (e) {
        console.error('[AuditFetcher] Error saving poll time file:', e.message);
    }
}
function mapRow(r) {
    let sqlText = null;
    if (r.SQL_TEXT !== null && r.SQL_TEXT !== undefined) {
        try { sqlText = String(r.SQL_TEXT); } catch (e) { sqlText = null; }
    }

    let sqlBinds = null;
    if (r.SQL_BINDS !== null && r.SQL_BINDS !== undefined) {
        try { sqlBinds = String(r.SQL_BINDS); } catch (e) { sqlBinds = null; }
    }

    return {
        entry_id: r.ENTRY_ID,
        source: 'UNIFIED_AUDIT',
        event_category: classifyEvent(r),
        audit_type: r.AUDIT_TYPE || null,
        event_time: r.EVENT_TIMESTAMP ? new Date(r.EVENT_TIMESTAMP).toISOString() : null,
        operation: r.ACTION_NAME || null,
        object_schema: r.OBJECT_SCHEMA || null,
        object_name: r.OBJECT_NAME || null,
        object_type: null,
        new_schema: r.NEW_SCHEMA || null,
        new_name: r.NEW_NAME || null,
        db_user: r.DBUSERNAME || null,
        current_user: r.CURRENT_USER || null,
        os_user: r.OS_USERNAME || null,
        client_host: r.USERHOST || null,
        client_program: r.CLIENT_PROGRAM_NAME || null,
        client_identifier: r.CLIENT_IDENTIFIER || null,
        proxy_user: r.DBPROXY_USERNAME || null,
        global_user_id: r.GLOBAL_USERID || null,
        auth_type: r.AUTHENTICATION_TYPE || null,
        target_user: r.TARGET_USER || null,
        sql_text: sqlText,
        sql_binds: sqlBinds,
        additional_info: r.ADDITIONAL_INFO || null,
        return_code: r.RETURN_CODE ?? 0,
        event_status: (r.RETURN_CODE === 0 || r.RETURN_CODE === null) ? 'SUCCESS' : 'FAILURE',
        audit_policies: r.UNIFIED_AUDIT_POLICIES || null,
        fga_policy_name: r.FGA_POLICY_NAME || null,
        session_id: r.SESSIONID ? String(r.SESSIONID) : null,
        statement_id: r.STATEMENT_ID || null,
        scn: r.SCN ?? null,
        system_privilege: r.SYSTEM_PRIVILEGE_USED || r.SYSTEM_PRIVILEGE || null,
        object_privileges: r.OBJECT_PRIVILEGES || null,
        is_sensitive: r.FGA_POLICY_NAME ? 1 : 0
    };
}

// ─── MAIN COLLECTOR ───────────────────────────────────────────────────────────

async function collectAuditEvents() {
    let conn;

    try {
        conn = await oracledb.getConnection({
            user: process.env.DB_AUDIT_USER,
            password: process.env.DB_AUDIT_PASSWORD,
            connectString: process.env.DB_CONNECT_STRING  // PDB direct
        });

        // console.log('Changing Container');

        // await conn.execute(`ALTER SESSION SET CONTAINER = ORCLPDB1`);

        // console.log('Container Changed');

        // ── Full-DB query — Option B: no schema filter here
        // We collect everything; processor-side filtering handles what to store/show.
        // FETCH FIRST 500 ensures bounded batch size per poll cycle.
        // If DB is very active, multiple poll cycles catch up naturally.
        const lastPollTime = getLastPollTime();
        const now = new Date();
        console.log(`[AuditFetcher] Polling for events from ${lastPollTime.toISOString()} to now--> ${now.toISOString()}...`);
        const result = await conn.execute(
            `SELECT
                    ENTRY_ID,
                    EVENT_TIMESTAMP,
                    DBUSERNAME,
                    USERHOST,
                    OS_USERNAME,
                    TERMINAL,
                    CLIENT_PROGRAM_NAME,
                    CLIENT_IDENTIFIER,
                    DBPROXY_USERNAME,
                    GLOBAL_USERID,
                    AUTHENTICATION_TYPE,
                    ACTION_NAME,
                    OBJECT_SCHEMA,
                    OBJECT_NAME,
                    SQL_TEXT,
                    SQL_BINDS,
                    RETURN_CODE,
                    UNIFIED_AUDIT_POLICIES,
                    FGA_POLICY_NAME,
                    SESSIONID,
                    SCN,
                    SYSTEM_PRIVILEGE_USED,
                    SYSTEM_PRIVILEGE,
                    OBJECT_PRIVILEGES,
                    AUDIT_TYPE,
                    STATEMENT_ID,
                    NEW_SCHEMA,
                    NEW_NAME,
                    TARGET_USER,
                    ADDITIONAL_INFO,
                    CURRENT_USER
                FROM UNIFIED_AUDIT_TRAIL
                WHERE EVENT_TIMESTAMP > :lastPollTime
            AND EVENT_TIMESTAMP <= :now
            AND DBUSERNAME NOT IN ('DBGUARD_AUDIT', 'C##DBGUARD', 'DB_GUARD', 'AUDSYS', 'ORACLE_OCM', 'DV_OWNER', 'DVSYS', 'GSMADMIN_INTERNAL', 'GSMCATUSER', 'GSMUSER', 'APPQOSSYS', 'C##PROMETHEUS')
            AND (OBJECT_NAME IS NULL OR (
                OBJECT_NAME NOT IN (
                    'DBMS_LOCK_ALLOCATED', 'PRODUCT_COMPONENT_VERSION',
                    'USER$', 'OBJ$', 'USER_EDITIONING$', 'RLS$',
                    '_CURRENT_EDITION_OBJ', 'DBA_POLICIES',
                    'SYSAUTH$', 'OBJAUTH$', 'CON$', 'DEPENDENCY$',
                    'CCOL$', 'CDEF$', 'COL$', 'ICOL$', 'IND$',
                    'SEG$', 'TAB$', 'CLU$', 'BOOTSTRAP$', 'DBGUARD_SESSION_IPS', 'DBGUARD_AUDIT', 'STATS_ADVISOR_FILTER_OBJ$', 'C##PROMETHEUS'
                )
                AND OBJECT_NAME NOT LIKE 'X$%'
                AND OBJECT_NAME NOT LIKE 'GV$%'
                AND OBJECT_NAME NOT LIKE 'V$%'
                AND OBJECT_NAME NOT LIKE 'V_$%'
                AND OBJECT_NAME NOT LIKE 'SYS_%'
                AND OBJECT_NAME NOT LIKE '/_%' ESCAPE '/'
                AND OBJECT_NAME NOT LIKE 'ISEQ$$_%'
                AND OBJECT_NAME NOT LIKE 'METAXSL%'
            ))
            AND NOT (
                DBUSERNAME IN ('SYS', 'SYSTEM')
                AND ACTION_NAME IN ('SELECT', 'EXECUTE', 'ALTER SESSION', 'COMMIT')
            )
            AND NOT (
                DBUSERNAME = 'SYS'
                AND ACTION_NAME = 'GRANT'
                AND (OBJECT_NAME LIKE 'V_$%' OR OBJECT_NAME LIKE 'ORA_TEMP%')
            )
            AND ACTION_NAME IN (
                'INSERT', 'UPDATE', 'DELETE', 'MERGE', 'SELECT',
                'LOGON', 'LOGOFF',
                'CREATE TABLE', 'DROP TABLE', 'ALTER TABLE', 'TRUNCATE TABLE',
                'CREATE INDEX', 'DROP INDEX',
                'CREATE VIEW', 'DROP VIEW',
                'CREATE PROCEDURE', 'DROP PROCEDURE', 'ALTER PROCEDURE',
                'CREATE FUNCTION', 'DROP FUNCTION',
                'CREATE TRIGGER', 'DROP TRIGGER', 'ALTER TRIGGER',
                'CREATE SEQUENCE', 'DROP SEQUENCE',
                'CREATE SYNONYM', 'DROP SYNONYM',
                'CREATE DATABASE LINK', 'DROP DATABASE LINK',
                'CREATE USER', 'DROP USER', 'ALTER USER',
                'CREATE ROLE', 'DROP ROLE', 'ALTER ROLE',
                'GRANT', 'REVOKE',
                'ALTER SYSTEM', 'ALTER DATABASE',
                'AUDIT', 'NOAUDIT',
                'CREATE MATERIALIZED VIEW', 'DROP MATERIALIZED VIEW'
            )
            ORDER BY EVENT_TIMESTAMP ASC
            FETCH FIRST 500 ROWS ONLY`,
            {
                lastPollTime: lastPollTime,
                now: now
            },
            { outFormat: oracledb.OUT_FORMAT_OBJECT, fetchArraySize: 500 }
        );

        if (result.rows.length === 0) {
            console.log('[AuditFetcher] No new audit events.');
            return { events: [], maxPollTime: null };
        }

        // Use the raw Oracle timestamp of the LAST row as the new poll bookmark.
        // Do NOT round-trip through new Date().toISOString() — that truncates Oracle's
        // microsecond precision to milliseconds, causing the boundary event to be
        // re-fetched on the next cycle (EVENT_TIMESTAMP > truncated_ms picks it up again).
        const lastRow = result.rows[result.rows.length - 1];

        // Convert Oracle timestamp → JS Date → add 1ms to push bookmark strictly
        // PAST the last event. This prevents the boundary event from being re-fetched
        // on the next cycle (EVENT_TIMESTAMP > bookmark, not >=).
        // Adding 1ms is safe — Oracle UAT timestamps are microsecond precision,
        // and the next real event will always be at least several ms later.
        const lastEventTime = new Date(lastRow.EVENT_TIMESTAMP);
        const maxPollTime = new Date(lastEventTime.getTime() + 1).toISOString();

        console.log(`[AuditFetcher] Fetched ${result.rows.length} event(s). ` +
            `Range: ${lastPollTime.toISOString()} → ${maxPollTime}`);

        return { events: result.rows.map(r => mapRow(r)), maxPollTime };

    } catch (err) {
        console.error('[AuditFetcher] Error:', err.message);
        return { events: [], maxPollTime: null };  // was maxEntryId, change to maxPollTime
    } finally {
        if (conn) {
            try { await conn.close(); } catch (e) {
                console.error('[AuditFetcher] Error closing connection:', e.message);
            }
        }
    }
}

module.exports = { collectAuditEvents, saveLastPollTime };
