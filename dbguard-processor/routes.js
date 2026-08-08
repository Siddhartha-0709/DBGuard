// /opt/dbguard-processor/routes.js

const express = require('express');
const router = express.Router();
const { getConnection } = require('./db');

const { exec } = require('child_process');
const { v4: uuidv4 } = require('uuid');


// ─── SUMMARY ────────────────────────────────────────────────────────
router.get('/summary', async (req, res) => {
    let conn;
    try {
        conn = await getConnection();

        const [events, alerts, severity, recentAlerts] = await Promise.all([
            conn.execute(`SELECT COUNT(*) AS TOTAL, 
                SUM(CASE WHEN EVENT_STATUS = 'SUCCESS' THEN 1 ELSE 0 END) AS SUCCESS_COUNT,
                SUM(CASE WHEN EVENT_STATUS = 'FAILURE' THEN 1 ELSE 0 END) AS FAILURE_COUNT
                FROM DBGUARD_EVENTS`),

            conn.execute(`SELECT COUNT(*) AS TOTAL_ALERTS,
                SUM(CASE WHEN IS_ACKNOWLEDGED = 0 THEN 1 ELSE 0 END) AS UNACK_ALERTS
                FROM DBGUARD_ALERTS`),

            conn.execute(`SELECT 
                SUM(CASE WHEN SEVERITY = 'CRITICAL' THEN 1 ELSE 0 END) AS CRITICAL,
                SUM(CASE WHEN SEVERITY = 'HIGH' THEN 1 ELSE 0 END) AS HIGH,
                SUM(CASE WHEN SEVERITY = 'MEDIUM' THEN 1 ELSE 0 END) AS MEDIUM,
                SUM(CASE WHEN SEVERITY = 'LOW' THEN 1 ELSE 0 END) AS LOW
                FROM DBGUARD_ALERTS`),

            conn.execute(`SELECT A.ALERT_ID, A.SEVERITY, A.SEVERITY_SCORE, 
                A.RULE_TRIGGERED, A.AI_NARRATIVE, A.ALERT_TIME, A.IS_ACKNOWLEDGED,
                E.OPERATION, E.TABLE_NAME, E.DB_USER, E.CLIENT_HOST
                FROM DBGUARD_ALERTS A
                JOIN DBGUARD_EVENTS E ON A.EVENT_ID = E.EVENT_ID
                ORDER BY A.ALERT_TIME DESC
                FETCH FIRST 5 ROWS ONLY`,
                {}, { outFormat: require('oracledb').OUT_FORMAT_OBJECT })
        ]);

        res.json({
            total_events: events.rows[0][0],
            success_count: events.rows[0][1],
            failure_count: events.rows[0][2],
            total_alerts: alerts.rows[0][0],
            unack_alerts: alerts.rows[0][1],
            critical_count: severity.rows[0][0],
            high_count: severity.rows[0][1],
            medium_count: severity.rows[0][2],
            low_count: severity.rows[0][3],
            recent_alerts: recentAlerts.rows
        });

    } catch (err) {
        console.error('[Routes] /summary error:', err.message);
        res.status(500).json({ error: err.message });
    } finally {
        if (conn) await conn.close();
    }
});



// ─── EVENTS ─────────────────────────────────────────────────────────
router.get('/events', async (req, res) => {
    let conn;
    try {
        conn = await getConnection();
        const page = parseInt(req.query.page || 1);
        const limit = parseInt(req.query.limit || 20);
        const offset = (page - 1) * limit;
        const operation = req.query.operation || null;
        const db_user = req.query.db_user || null;
        const table_name = req.query.table_name || null;
        const status = req.query.status || null;

        let whereClause = 'WHERE 1=1 AND     NOT IN (\'C##DBGUARD\', \'DB_GUARD\', \'SYS\')'; // Exclude internal users
        const binds = {};

        if (operation) { whereClause += ' AND OPERATION = :operation'; binds.operation = operation; }
        if (db_user) { whereClause += ' AND DB_USER = :db_user'; binds.db_user = db_user; }
        if (table_name) { whereClause += ' AND TABLE_NAME = :table_name'; binds.table_name = table_name; }
        if (status) { whereClause += ' AND EVENT_STATUS = :status'; binds.status = status; }

        binds.limit = limit;
        binds.offset = offset;

        const result = await conn.execute(
            `SELECT EVENT_ID, SOURCE, SCN, EVENT_TIME, OPERATION, SCHEMA_NAME,
                    TABLE_NAME, DB_USER, CLIENT_IP, CLIENT_HOST, CLIENT_PROGRAM,
                    OS_USER, TERMINAL, EVENT_STATUS, SQL_REDO, SQL_UNDO,
                    AUDIT_POLICIES, SESSION_ID, COLUMN_CHANGES, COLLECTED_AT
             FROM DBGUARD_EVENTS
             ${whereClause}
             ORDER BY COLLECTED_AT DESC
             OFFSET :offset ROWS FETCH NEXT :limit ROWS ONLY`,
            binds,
            { outFormat: require('oracledb').OUT_FORMAT_OBJECT }
        );

        const countResult = await conn.execute(
            `SELECT COUNT(*) FROM DBGUARD_EVENTS ${whereClause}`,
            Object.fromEntries(Object.entries(binds).filter(([k]) => !['limit', 'offset'].includes(k)))
        );

        res.json({
            events: result.rows,
            total: countResult.rows[0][0],
            page,
            limit,
            total_pages: Math.ceil(countResult.rows[0][0] / limit)
        });

    } catch (err) {
        console.error('[Routes] /events error:', err.message);
        res.status(500).json({ error: err.message });
    } finally {
        if (conn) await conn.close();
    }
});


// GET Event by Date
router.get('/events/date', async (req, res) => {
    let conn;
    try {
        conn = await getConnection();
        const page       = parseInt(req.query.page  || 1);
        const limit      = parseInt(req.query.limit || 20);
        const offset     = (page - 1) * limit;
        const operation  = req.query.operation  || null;
        const db_user    = req.query.db_user    || null;
        const table_name = req.query.table_name || null;
        const status     = req.query.status     || null;
        const date_from  = req.query.date_from  || null;
        const date_to    = req.query.date_to    || null;

        let whereClause = `WHERE DB_USER NOT IN ('C##DBGUARD', 'DB_GUARD')`;
        const binds = {};

        if (operation)  { whereClause += ' AND OPERATION = :operation';           binds.operation  = operation;  }
        if (db_user)    { whereClause += ' AND DB_USER = :db_user';               binds.db_user    = db_user;    }
        if (table_name) { whereClause += ' AND UPPER(TABLE_NAME) LIKE :table_name'; binds.table_name = `%${table_name.toUpperCase()}%`; }
        if (status)     { whereClause += ' AND EVENT_STATUS = :status';           binds.status     = status;     }
        if (date_from)  { whereClause += ' AND EVENT_TIME >= :date_from';         binds.date_from  = new Date(date_from); }
        if (date_to)    {
            // add 1 day so date_to is inclusive
            const end = new Date(date_to)
            end.setDate(end.getDate() + 1)
            whereClause += ' AND EVENT_TIME < :date_to'
            binds.date_to = end
        }

        binds.limit  = limit;
        binds.offset = offset;

        const result = await conn.execute(
            `SELECT EVENT_ID, SOURCE, SCN, EVENT_TIME, OPERATION, SCHEMA_NAME,
                    TABLE_NAME, DB_USER, CLIENT_IP, CLIENT_HOST, CLIENT_PROGRAM,
                    OS_USER, TERMINAL, EVENT_STATUS, SQL_REDO, SQL_UNDO,
                    AUDIT_POLICIES, SESSION_ID, COLUMN_CHANGES, COLLECTED_AT
             FROM DBGUARD_EVENTS
             ${whereClause}
             ORDER BY COLLECTED_AT DESC
             OFFSET :offset ROWS FETCH NEXT :limit ROWS ONLY`,
            binds,
            { outFormat: require('oracledb').OUT_FORMAT_OBJECT }
        );

        const countResult = await conn.execute(
            `SELECT COUNT(*) FROM DBGUARD_EVENTS ${whereClause}`,
            Object.fromEntries(Object.entries(binds).filter(([k]) => !['limit', 'offset'].includes(k)))
        );

        res.json({
            events:      result.rows,
            total:       countResult.rows[0][0],
            page,
            limit,
            total_pages: Math.ceil(countResult.rows[0][0] / limit)
        });

    } catch (err) {
        console.error('[Routes] /events error:', err.message);
        res.status(500).json({ error: err.message });
    } finally {
        if (conn) await conn.close();
    }
});

// ─── ALERTS ─────────────────────────────────────────────────────────
router.get('/alerts', async (req, res) => {
    let conn;
    try {
        conn = await getConnection();
        const page = parseInt(req.query.page || 1);
        const limit = parseInt(req.query.limit || 20);
        const offset = (page - 1) * limit;
        const severity = req.query.severity || null;
        const unack = req.query.unack || null;

        let whereClause = "WHERE DB_USER NOT IN ('C##DBGUARD', 'DB_GUARD')"; // Exclude internal users
        const binds = {};

        if (severity) { whereClause += ' AND A.SEVERITY = :severity'; binds.severity = severity; }
        if (unack === 'true') { whereClause += ' AND A.IS_ACKNOWLEDGED = 0'; }

        binds.limit = limit;
        binds.offset = offset;

        const result = await conn.execute(
            `SELECT A.ALERT_ID, A.EVENT_ID, A.SEVERITY, A.SEVERITY_SCORE,
                A.RULE_TRIGGERED, A.AI_NARRATIVE, A.ALERT_TIME,
                A.IS_ACKNOWLEDGED, A.ACKNOWLEDGED_BY, A.ACKNOWLEDGED_AT,
                E.OPERATION, E.TABLE_NAME, E.DB_USER, E.CLIENT_HOST,
                E.CLIENT_PROGRAM, E.EVENT_TIME, E.SQL_REDO, E.EVENT_STATUS
             FROM DBGUARD_ALERTS A
             JOIN DBGUARD_EVENTS E ON A.EVENT_ID = E.EVENT_ID
             ${whereClause}
             ORDER BY A.ALERT_TIME DESC
             OFFSET :offset ROWS FETCH NEXT :limit ROWS ONLY`,
            binds,
            { outFormat: require('oracledb').OUT_FORMAT_OBJECT }
        );

        const countResult = await conn.execute(
            `SELECT COUNT(*) FROM DBGUARD_ALERTS A
             JOIN DBGUARD_EVENTS E ON A.EVENT_ID = E.EVENT_ID
             ${whereClause}`,
            Object.fromEntries(Object.entries(binds).filter(([k]) => !['limit', 'offset'].includes(k)))
        );

        res.json({
            alerts: result.rows,
            total: countResult.rows[0][0],
            page,
            limit,
            total_pages: Math.ceil(countResult.rows[0][0] / limit)
        });

    } catch (err) {
        console.error('[Routes] /alerts error:', err.message);
        res.status(500).json({ error: err.message });
    } finally {
        if (conn) await conn.close();
    }
});

// ─── ACKNOWLEDGE ALERT ───────────────────────────────────────────────
router.post('/alerts/:id/ack', async (req, res) => {
    let conn;
    try {
        conn = await getConnection();
        const { id } = req.params;
        const { acknowledged_by } = req.body;

        await conn.execute(
            `UPDATE DBGUARD_ALERTS SET
                IS_ACKNOWLEDGED  = 1,
                ACKNOWLEDGED_BY  = :ack_by,
                ACKNOWLEDGED_AT  = SYSTIMESTAMP
             WHERE ALERT_ID = :alert_id`,
            { ack_by: acknowledged_by || 'SYSTEM', alert_id: id }
        );
        await conn.commit();

        res.json({ status: 'acknowledged', alert_id: id });

    } catch (err) {
        console.error('[Routes] /alerts/:id/ack error:', err.message);
        res.status(500).json({ error: err.message });
    } finally {
        if (conn) await conn.close();
    }
});

// ─── TOP USERS ───────────────────────────────────────────────────────
router.get('/top-users', async (req, res) => {
    let conn;
    try {
        conn = await getConnection();
        const result = await conn.execute(
            `SELECT DB_USER, COUNT(*) AS EVENT_COUNT,
                SUM(CASE WHEN EVENT_STATUS = 'FAILURE' THEN 1 ELSE 0 END) AS FAILURE_COUNT
             FROM DBGUARD_EVENTS
             WHERE DB_USER IS NOT NULL
             GROUP BY DB_USER
             ORDER BY EVENT_COUNT DESC
             FETCH FIRST 10 ROWS ONLY`,
            {}, { outFormat: require('oracledb').OUT_FORMAT_OBJECT }
        );
        res.json({ top_users: result.rows });
    } catch (err) {
        console.error('[Routes] /top-users error:', err.message);
        res.status(500).json({ error: err.message });
    } finally {
        if (conn) await conn.close();
    }
});

// ─── TOP TABLES ──────────────────────────────────────────────────────
router.get('/top-tables', async (req, res) => {
    let conn;
    try {
        conn = await getConnection();
        const result = await conn.execute(
            `SELECT TABLE_NAME, COUNT(*) AS EVENT_COUNT,
                SUM(CASE WHEN OPERATION = 'INSERT' THEN 1 ELSE 0 END) AS INSERT_COUNT,
                SUM(CASE WHEN OPERATION = 'UPDATE' THEN 1 ELSE 0 END) AS UPDATE_COUNT,
                SUM(CASE WHEN OPERATION = 'DELETE' THEN 1 ELSE 0 END) AS DELETE_COUNT,
                SUM(CASE WHEN OPERATION = 'SELECT' THEN 1 ELSE 0 END) AS SELECT_COUNT
             FROM DBGUARD_EVENTS
             WHERE TABLE_NAME IS NOT NULL
             GROUP BY TABLE_NAME
             ORDER BY EVENT_COUNT DESC
             FETCH FIRST 10 ROWS ONLY`,
            {}, { outFormat: require('oracledb').OUT_FORMAT_OBJECT }
        );
        res.json({ top_tables: result.rows });
    } catch (err) {
        console.error('[Routes] /top-tables error:', err.message);
        res.status(500).json({ error: err.message });
    } finally {
        if (conn) await conn.close();
    }
});

// ─── REPORTS ─────────────────────────────────────────────────────────
router.get('/reports/activity', async (req, res) => {
    let conn;
    try {
        conn = await getConnection();
        const result = await conn.execute(
            `SELECT TRUNC(EVENT_TIME) AS EVENT_DATE,
                COUNT(*) AS TOTAL_EVENTS,
                SUM(CASE WHEN EVENT_STATUS = 'SUCCESS' THEN 1 ELSE 0 END) AS SUCCESS_COUNT,
                SUM(CASE WHEN EVENT_STATUS = 'FAILURE' THEN 1 ELSE 0 END) AS FAILURE_COUNT,
                SUM(CASE WHEN OPERATION = 'INSERT' THEN 1 ELSE 0 END) AS INSERT_COUNT,
                SUM(CASE WHEN OPERATION = 'UPDATE' THEN 1 ELSE 0 END) AS UPDATE_COUNT,
                SUM(CASE WHEN OPERATION = 'DELETE' THEN 1 ELSE 0 END) AS DELETE_COUNT,
                SUM(CASE WHEN OPERATION = 'SELECT' THEN 1 ELSE 0 END) AS SELECT_COUNT
             FROM DBGUARD_EVENTS
             GROUP BY TRUNC(EVENT_TIME)
             ORDER BY EVENT_DATE DESC
             FETCH FIRST 30 ROWS ONLY`,
            {}, { outFormat: require('oracledb').OUT_FORMAT_OBJECT }
        );
        res.json({ report: result.rows });
    } catch (err) {
        console.error('[Routes] /reports/activity error:', err.message);
        res.status(500).json({ error: err.message });
    } finally {
        if (conn) await conn.close();
    }
});

router.get('/reports/logins', async (req, res) => {
    let conn;
    try {
        conn = await getConnection();
        const result = await conn.execute(
            `SELECT EVENT_TIME, DB_USER, CLIENT_HOST, CLIENT_PROGRAM,
                    OS_USER, EVENT_STATUS, SESSION_ID, AUTH_TYPE
               FROM DBGUARD_EVENTS
              WHERE OPERATION IN ('LOGON', 'LOGOFF')
              ORDER BY EVENT_TIME DESC
              FETCH FIRST 100 ROWS ONLY`
            ,
            {}, { outFormat: require('oracledb').OUT_FORMAT_OBJECT }
        );
        res.json({ report: result.rows });
    } catch (err) {
        console.error('[Routes] /reports/logins error:', err.message);
        res.status(500).json({ error: err.message });
    } finally {
        if (conn) await conn.close();
    }
});

router.get('/reports/ddl', async (req, res) => {
    let conn;
    try {
        conn = await getConnection();
        const result = await conn.execute(
            `SELECT EVENT_TIME, DB_USER, OPERATION, TABLE_NAME,
                    CLIENT_HOST, SQL_REDO, EVENT_STATUS
                FROM DBGUARD_EVENTS
                WHERE OPERATION IN ('CREATE TABLE','DROP TABLE','ALTER TABLE',
                                    'CREATE INDEX','DROP INDEX','CREATE PROCEDURE',
                                    'DROP PROCEDURE','ALTER PROCEDURE')
                ORDER BY EVENT_TIME DESC
                FETCH FIRST 100 ROWS ONLY`,
            {}, {
            outFormat: require('oracledb').OUT_FORMAT_OBJECT,
            fetchTypeMap: { SQL_REDO: { type: require('oracledb').STRING } }
        }
        );
        // console.log('[DDL Debug] SQL_REDO type:', typeof result.rows[0]?.SQL_REDO, result.rows[0]?.SQL_REDO?.constructor?.name);
        // console.log('[DDL Debug] Sample SQL_REDO value:', result.rows[0]?.SQL_REDO);
        const rows = result.rows.map(r => ({
            ...r,
            SQL_REDO: r.SQL_REDO ? String(r.SQL_REDO) : null
        }));
        console.log('[DDL Debug] First row keys:', Object.keys(result.rows[0] || {}));
        console.log('[DDL Debug] SQL_REDO raw:', JSON.stringify(result.rows[0]?.SQL_REDO));
        console.log('[DDL Debug] SQL_REDO prototype:', Object.getPrototypeOf(result.rows[0]?.SQL_REDO));
        res.json({ report: rows });
    } catch (err) {
        console.error('[Routes] /reports/ddl error:', err.message);
        res.status(500).json({ error: err.message });
    } finally {
        if (conn) await conn.close();
    }
});

router.get('/reports/compliance', async (req, res) => {
    let conn;
    try {
        conn = await getConnection();
        const result = await conn.execute(
            `SELECT E.EVENT_TIME, E.DB_USER, E.OPERATION, E.TABLE_NAME,
    E.CLIENT_HOST, E.CLIENT_PROGRAM, E.OS_USER, E.EVENT_STATUS,
    TO_CHAR(E.SQL_REDO) AS SQL_REDO, A.SEVERITY, A.RULE_TRIGGERED, A.AI_NARRATIVE
             FROM DBGUARD_EVENTS E
             LEFT JOIN DBGUARD_ALERTS A ON E.EVENT_ID = A.EVENT_ID
             ORDER BY E.EVENT_TIME DESC
             FETCH FIRST 200 ROWS ONLY`,
            {}, { outFormat: require('oracledb').OUT_FORMAT_OBJECT }
        );
        const rows = result.rows.map(r => ({
            ...r,
            SQL_REDO: r.SQL_REDO ? String(r.SQL_REDO) : null
        }));
        res.json({ report: rows });
    } catch (err) {
        console.error('[Routes] /reports/compliance error:', err.message);
        res.status(500).json({ error: err.message });
    } finally {
        if (conn) await conn.close();
    }
});

// ─── ADDITIONS TO routes.js (append before module.exports) ──────────────────
// Phase 2 — Sensitive objects management API

// GET /dashboard/sensitive-objects
// Returns all registered sensitive objects with their metadata
router.get('/sensitive-objects', async (req, res) => {
    let conn;
    try {
        conn = await getConnection();
        const result = await conn.execute(
            `SELECT ID, SCHEMA_NAME, OBJECT_NAME, SENSITIVITY, REASON,
                    SENSITIVE_COLUMNS, DETECTION_METHOD, ADDED_BY, ADDED_AT, IS_ACTIVE
             FROM DBGUARD_SENSITIVE_OBJECTS
             ORDER BY SENSITIVITY DESC, SCHEMA_NAME, OBJECT_NAME`,
            {},
            { outFormat: require('oracledb').OUT_FORMAT_OBJECT }
        );
        res.json({ sensitive_objects: result.rows });
    } catch (err) {
        console.error('[Routes] /sensitive-objects error:', err.message);
        res.status(500).json({ error: err.message });
    } finally {
        if (conn) await conn.close();
    }
});

// POST /dashboard/sensitive-objects
// Admin manually registers a table as sensitive
router.post('/sensitive-objects', async (req, res) => {
    let conn;
    try {
        const { schema_name, object_name, sensitivity, reason, added_by } = req.body;
        let sensitive_columns = req.body.sensitive_columns;

        // Normalize — frontend may send array or comma-string, DB expects string
        if (Array.isArray(sensitive_columns)) {
            sensitive_columns = sensitive_columns.join(',');
        }
        if (sensitive_columns) {
            sensitive_columns = sensitive_columns.toUpperCase().trim();
        }

        if (!schema_name || !object_name || !sensitivity) {
            return res.status(400).json({ error: 'schema_name, object_name, sensitivity required' });
        }
        if (!['CRITICAL', 'HIGH', 'MEDIUM'].includes(sensitivity.toUpperCase())) {
            return res.status(400).json({ error: 'sensitivity must be CRITICAL, HIGH, or MEDIUM' });
        }

        conn = await getConnection();
        const id = require('crypto').randomUUID();

        await conn.execute(
            `INSERT INTO DBGUARD_SENSITIVE_OBJECTS
                (ID, SCHEMA_NAME, OBJECT_NAME, SENSITIVITY, REASON,
                 SENSITIVE_COLUMNS, DETECTION_METHOD, ADDED_BY, IS_ACTIVE)
             VALUES (:id, :schema, :obj, :sens, :reason, :cols, 'MANUAL', :added_by, 1)`,
            {
                id,
                schema: schema_name.toUpperCase(),
                obj: object_name.toUpperCase(),
                sens: sensitivity.toUpperCase(),
                reason: reason || null,
                cols: sensitive_columns || null,
                added_by: added_by || 'ADMIN'
            }
        );
        await conn.commit();

        res.json({ status: 'created', id });
    } catch (err) {
        if (err.message && err.message.includes('ORA-00001')) {
            return res.status(409).json({ error: 'Object already registered as sensitive' });
        }
        console.error('[Routes] POST /sensitive-objects error:', err.message);
        res.status(500).json({ error: err.message });
    } finally {
        if (conn) await conn.close();
    }
});

// DELETE /dashboard/sensitive-objects/:id
// Deactivates (soft delete) a sensitive object registration
router.delete('/sensitive-objects/:id', async (req, res) => {
    let conn;
    try {
        conn = await getConnection();
        await conn.execute(
            `UPDATE DBGUARD_SENSITIVE_OBJECTS SET IS_ACTIVE = 0 WHERE ID = :id`,
            { id: req.params.id }
        );
        await conn.commit();
        res.json({ status: 'deactivated', id: req.params.id });
    } catch (err) {
        console.error('[Routes] DELETE /sensitive-objects error:', err.message);
        res.status(500).json({ error: err.message });
    } finally {
        if (conn) await conn.close();
    }
});

// GET /dashboard/sensitive-events
// Events involving sensitive tables — for the sensitive data access report
router.get('/sensitive-events', async (req, res) => {
    let conn;
    try {
        conn = await getConnection();
        const page = parseInt(req.query.page || 1);
        const limit = parseInt(req.query.limit || 20);
        const offset = (page - 1) * limit;

        const result = await conn.execute(
            `SELECT EVENT_ID, EVENT_TIME, EVENT_CATEGORY, OPERATION,
                    SCHEMA_NAME, TABLE_NAME, DB_USER, CLIENT_HOST,
                    CLIENT_PROGRAM, OS_USER, EVENT_STATUS,
                    SENSITIVITY_LEVEL, SENSITIVITY_REASON,
                    FGA_POLICY_NAME, SQL_TEXT, COLLECTED_AT
             FROM DBGUARD_EVENTS
             WHERE IS_SENSITIVE = 1
             ORDER BY EVENT_TIME DESC
             OFFSET :offset ROWS FETCH NEXT :limit ROWS ONLY`,
            { offset, limit },
            { outFormat: require('oracledb').OUT_FORMAT_OBJECT }
        );

        const countResult = await conn.execute(
            `SELECT COUNT(*) FROM DBGUARD_EVENTS WHERE IS_SENSITIVE = 1`
        );

        res.json({
            events: result.rows,
            total: countResult.rows[0][0],
            page,
            limit,
            total_pages: Math.ceil(countResult.rows[0][0] / limit)
        });
    } catch (err) {
        console.error('[Routes] /sensitive-events error:', err.message);
        res.status(500).json({ error: err.message });
    } finally {
        if (conn) await conn.close();
    }
});

// GET /dashboard/sessions
// Session-level view — who logged in, what they did, risk score
router.get('/sessions', async (req, res) => {
    let conn;
    try {
        conn = await getConnection();
        const page = parseInt(req.query.page || 1);
        const limit = parseInt(req.query.limit || 20);
        const offset = (page - 1) * limit;

        const result = await conn.execute(
            `SELECT SESSION_ID, DB_USER, CLIENT_HOST, CLIENT_PROGRAM,
                    OS_USER, AUTH_TYPE, LOGON_TIME, LOGOFF_TIME,
                    TOTAL_EVENTS, TOTAL_DML, TOTAL_DDL, TOTAL_SELECTS,
                    TOTAL_FAILURES, TOTAL_PRIVILEGE_OPS,
                    SESSION_RISK, IS_SUSPICIOUS, LAST_SEEN
             FROM DBGUARD_SESSIONS
             ORDER BY LOGON_TIME DESC
             OFFSET :offset ROWS FETCH NEXT :limit ROWS ONLY`,
            { offset, limit },
            { outFormat: require('oracledb').OUT_FORMAT_OBJECT }
        );

        const countResult = await conn.execute(
            `SELECT COUNT(*) FROM DBGUARD_SESSIONS`
        );

        res.json({
            sessions: result.rows,
            total: countResult.rows[0][0],
            page,
            limit,
            total_pages: Math.ceil(countResult.rows[0][0] / limit)
        });
    } catch (err) {
        console.error('[Routes] /sessions error:', err.message);
        res.status(500).json({ error: err.message });
    } finally {
        if (conn) await conn.close();
    }
});

router.get('/sessions/suspicious', async (req, res) => {
    let conn;
    try {
        conn = await getConnection();
        const result = await conn.execute(
            `SELECT SESSION_ID, DB_USER, CLIENT_HOST, CLIENT_PROGRAM,
                    OS_USER, AUTH_TYPE, LOGON_TIME, LOGOFF_TIME,
                    TOTAL_EVENTS, TOTAL_DML, TOTAL_DDL, TOTAL_SELECTS,
                    TOTAL_FAILURES, TOTAL_PRIVILEGE_OPS,
                    SESSION_RISK, LAST_SEEN
             FROM DBGUARD_SESSIONS
             WHERE IS_SUSPICIOUS = 1
             ORDER BY SESSION_RISK DESC, LOGON_TIME DESC
             FETCH FIRST 50 ROWS ONLY`,
            {},
            { outFormat: require('oracledb').OUT_FORMAT_OBJECT }
        );
        res.json({ suspicious_sessions: result.rows });
    } catch (err) {
        res.status(500).json({ error: err.message });
    } finally {
        if (conn) await conn.close();
    }
});

// GET /dashboard/reports/history — list generated reports
router.get('/reports/history', async (req, res) => {
    let conn;
    try {
        conn = await getConnection();
        const result = await conn.execute(
            `SELECT REPORT_ID, REPORT_TYPE, REPORT_DATE, TOTAL_EVENTS,
                    SUCCESS_COUNT, FAILURE_COUNT, TOP_USER, TOP_TABLE,
                    CRITICAL_COUNT, HIGH_COUNT, MEDIUM_COUNT, LOW_COUNT,
                    GENERATED_AT
             FROM DBGUARD_REPORTS
             ORDER BY REPORT_DATE DESC
             FETCH FIRST 90 ROWS ONLY`,
            {},
            { outFormat: require('oracledb').OUT_FORMAT_OBJECT }
        );
        res.json({ reports: result.rows });
    } catch (err) {
        res.status(500).json({ error: err.message });
    } finally {
        if (conn) await conn.close();
    }
});

// POST /dashboard/reports/generate — trigger on-demand for a specific date
router.post('/reports/generate', async (req, res) => {
    try {
        const { date } = req.body; // expects "YYYY-MM-DD", defaults to yesterday
        const { generateDailyReport } = require('./reporter');
        const targetDate = date ? new Date(date) : null;
        const reportId = await generateDailyReport(targetDate);
        if (reportId) {
            res.json({ status: 'generated', report_id: reportId });
        } else {
            res.json({ status: 'skipped', reason: 'already exists or no data' });
        }
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});


// POST /ingest-ip-sessions
// Receives IP session records from collector, stores in DBGUARD_IP_SESSIONS
router.post('/ingest-ip-sessions', async (req, res) => {
    const { sessions } = req.body;
    if (!sessions || sessions.length === 0) {
        return res.json({ stored: 0 });
    }

    let conn;
    let stored = 0;
    try {
        conn = await getConnection();
        const { v4: uuidv4 } = require('uuid');

        for (const s of sessions) {
            try {
                await conn.execute(
                    `INSERT INTO DBGUARD_IP_SESSIONS (
                        ID, SESSION_SID, SESSION_SERIAL, DB_USER,
                        CLIENT_IP, CLIENT_HOST, CLIENT_PROGRAM,
                        OS_USER, LOGON_TIME, SESSION_STATUS
                    ) VALUES (
                        :id, :sid, :serial, :db_user,
                        :client_ip, :client_host, :client_program,
                        :os_user, :logon_time, :status
                    )`,
                    {
                        id: uuidv4(),
                        sid: s.session_sid || null,
                        serial: s.session_serial || null,
                        db_user: s.db_user || null,
                        client_ip: s.client_ip || null,
                        client_host: s.client_host || null,
                        client_program: s.client_program || null,
                        os_user: s.os_user || null,
                        logon_time: s.logon_time ? new Date(s.logon_time) : new Date(),
                        status: s.session_status || 'ACTIVE'
                    }
                );
                stored++;
            } catch (e) {
                if (!e.message.includes('ORA-00001')) {
                    console.error('[IngestIP] Row error:', e.message);
                }
            }
        }
        await conn.commit();
        res.json({ stored });
    } catch (err) {
        console.error('[IngestIP] Error:', err.message);
        res.status(500).json({ error: err.message });
    } finally {
        if (conn) await conn.close();
    }
});

// GET /dashboard/ip-sessions
// Frontend display — user, IP, host, status, login time
router.get('/ip-sessions', async (req, res) => {
    let conn;
    try {
        conn = await getConnection();
        const page = parseInt(req.query.page || 1);
        const limit = parseInt(req.query.limit || 50);
        const offset = (page - 1) * limit;

        const result = await conn.execute(
            `SELECT ID, DB_USER, CLIENT_IP, CLIENT_HOST,
                    CLIENT_PROGRAM, OS_USER, SESSION_SID,
                    SESSION_SERIAL, LOGON_TIME, LOGOFF_TIME,
                    SESSION_STATUS, COLLECTED_AT
             FROM DBGUARD_IP_SESSIONS
             ORDER BY LOGON_TIME DESC
             OFFSET :offset ROWS FETCH NEXT :limit ROWS ONLY`,
            { offset, limit },
            { outFormat: require('oracledb').OUT_FORMAT_OBJECT }
        );

        const countResult = await conn.execute(
            `SELECT COUNT(*) FROM DBGUARD_IP_SESSIONS`
        );

        res.json({
            sessions: result.rows,
            total: countResult.rows[0][0],
            page,
            limit,
            total_pages: Math.ceil(countResult.rows[0][0] / limit)
        });
    } catch (err) {
        console.error('[Routes] /ip-sessions error:', err.message);
        res.status(500).json({ error: err.message });
    } finally {
        if (conn) await conn.close();
    }
});



// Strict IP validation — never pass unsanitized input to shell
function isValidIP(ip) {
    const ipv4 = /^(25[0-5]|2[0-4]\d|[01]?\d\d?)(\.(25[0-5]|2[0-4]\d|[01]?\d\d?)){3}$/;
    const ipv6 = /^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$/;
    return ipv4.test(ip) || ipv6.test(ip);
}

function execFirewall(command) {
    return new Promise((resolve) => {
        exec(command, { timeout: 10000 }, (error, stdout, stderr) => {
            resolve({
                success: !error,
                output: (stdout || stderr || '').trim(),
                code: error ? error.code : 0
            });
        });
    });
}

async function applyFirewallRule(ip, action, reason, executedBy, conn) {
    // Try firewalld first, fall back to iptables
    let result;
    let commandUsed;

    if (action === 'BLOCK') {
        commandUsed = `sudo firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="${ip}" port protocol="tcp" port="1521" drop'`;
        result = await execFirewall(commandUsed);

        if (!result.success) {
            // Fallback to iptables
            commandUsed = `sudo iptables -I INPUT -s ${ip} -p tcp --dport 1521 -j DROP`;
            result = await execFirewall(commandUsed);
        } else {
            await execFirewall('sudo firewall-cmd --reload');
        }
    } else {
        commandUsed = `sudo firewall-cmd --permanent --remove-rich-rule='rule family="ipv4" source address="${ip}" port protocol="tcp" port="1521" drop'`;
        result = await execFirewall(commandUsed);

        if (!result.success) {
            commandUsed = `sudo iptables -D INPUT -s ${ip} -p tcp --dport 1521 -j DROP`;
            result = await execFirewall(commandUsed);
        } else {
            await execFirewall('sudo firewall-cmd --reload');
        }
    }

    // Only update state if firewall operation actually succeeded
    if (result.success && action === 'UNBLOCK') {

        await conn.execute(
            `UPDATE DBGUARD_FIREWALL_RULES
            SET IS_ACTIVE = 0
          WHERE IP_ADDRESS = :ip
            AND ACTION = 'BLOCK'
            AND IS_ACTIVE = 1`,
            { ip }
        );

        // Separate transaction to avoid ORA-12838
        await conn.commit();
    }

    // Audit every attempt
    await conn.execute(
        `INSERT INTO DBGUARD_FIREWALL_RULES
                (RULE_ID,
                IP_ADDRESS,
                ACTION,
                REASON,
                EXECUTED_BY,
                OS_RESULT,
                IS_ACTIVE)
            VALUES
                (:rule_id,
                :ip,
                :action,
                :reason,
                :executed_by,
                :os_result,
                :is_active)`,
        {
            rule_id: uuidv4(),
            ip,
            action,
            reason: reason || null,
            executed_by: executedBy || 'API',
            os_result: `${commandUsed} → ${result.output}`.substring(0, 1000),

            // Active only when block succeeded
            is_active:
                (action === 'BLOCK' && result.success)
                    ? 1
                    : 0
        }
    );

    await conn.commit();
    return result;
}

// POST /api/firewall/block
router.post('/firewall/block', async (req, res) => {
    const { ip, reason, executed_by } = req.body;

    if (!ip || !isValidIP(ip)) {
        return res.status(400).json({ error: 'Valid IP address required' });
    }

    let conn;
    try {
        conn = await getConnection();

        // Check if already blocked
        const existing = await conn.execute(
            `SELECT COUNT(*)
                FROM DBGUARD_FIREWALL_RULES
                WHERE IP_ADDRESS = :ip
                AND IS_ACTIVE = 1`,
            { ip }
        );
        if (existing.rows[0][0] > 0) {
            return res.status(409).json({ error: 'IP already blocked' });
        }

        const result = await applyFirewallRule(ip, 'BLOCK', reason, executed_by, conn);

        console.log(`[Firewall] BLOCK ${ip} — ${result.success ? 'SUCCESS' : 'FAILED'}: ${result.output}`);
        res.json({
            status: result.success ? 'blocked' : 'failed',
            ip,
            output: result.output
        });
    } catch (err) {
        console.error('[Firewall] Block error:', err.message);
        res.status(500).json({ error: err.message });
    } finally {
        if (conn) await conn.close();
    }
});

// POST /api/firewall/unblock
router.post('/firewall/unblock', async (req, res) => {
    const { ip, reason, executed_by } = req.body;

    if (!ip || !isValidIP(ip)) {
        return res.status(400).json({ error: 'Valid IP address required' });
    }

    let conn;
    try {
        conn = await getConnection();
        const result = await applyFirewallRule(ip, 'UNBLOCK', reason, executed_by, conn);

        console.log(`[Firewall] UNBLOCK ${ip} — ${result.success ? 'SUCCESS' : 'FAILED'}: ${result.output}`);
        res.json({
            status: result.success ? 'unblocked' : 'failed',
            ip,
            output: result.output
        });
    } catch (err) {
        console.error('[Firewall] Unblock error:', err.message);
        res.status(500).json({ error: err.message });
    } finally {
        if (conn) await conn.close();
    }
});

// GET /dashboard/firewall-rules
// Audit log of all firewall actions
router.get('/firewall-rules', async (req, res) => {
    let conn;
    try {
        conn = await getConnection();
        const result = await conn.execute(
            `SELECT RULE_ID, IP_ADDRESS, ACTION, REASON,
                    EXECUTED_BY, EXECUTED_AT, OS_RESULT, IS_ACTIVE
             FROM DBGUARD_FIREWALL_RULES
             ORDER BY EXECUTED_AT DESC
             FETCH FIRST 100 ROWS ONLY`,
            {},
            { outFormat: require('oracledb').OUT_FORMAT_OBJECT }
        );
        res.json({ rules: result.rows });
    } catch (err) {
        console.error('[Routes] /firewall-rules error:', err.message);
        res.status(500).json({ error: err.message });
    } finally {
        if (conn) await conn.close();
    }
});



module.exports = router;