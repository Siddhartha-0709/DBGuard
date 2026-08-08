// /opt/dbguard-processor/reports-v2.js
// DBGuard AI — Detailed Audit Reports Router (v2)
// Mount this in server.js:  app.use('/dashboard/reports/v2', require('./reports-v2'))

const express = require('express');
const router  = express.Router();
const { getConnection } = require('./db');
const oracledb = require('oracledb');

/* ─── helpers ──────────────────────────────────────────────── */

/** Build a date-range WHERE fragment and bind vars for EVENT_TIME */
function dateRange(req, binds = {}, prefix = '') {
  let clause = '';
  if (req.query.date_from) {
    clause += ` AND ${prefix}EVENT_TIME >= :date_from`;
    binds.date_from = new Date(req.query.date_from);
  }
  if (req.query.date_to) {
    const end = new Date(req.query.date_to);
    end.setDate(end.getDate() + 1); // inclusive
    clause += ` AND ${prefix}EVENT_TIME < :date_to`;
    binds.date_to = end;
  }
  return clause;
}

function paging(req) {
  const page   = Math.max(1, parseInt(req.query.page  || 1));
  const limit  = Math.min(500, Math.max(1, parseInt(req.query.limit || 100)));
  const offset = (page - 1) * limit;
  return { page, limit, offset };
}

async function execQuery(conn, sql, binds, opts = {}) {
  return conn.execute(sql, binds, {
    outFormat: oracledb.OUT_FORMAT_OBJECT,
    fetchTypeMap: {
      SQL_REDO: { type: oracledb.STRING },
      SQL_UNDO: { type: oracledb.STRING },
      SQL_TEXT: { type: oracledb.STRING },
      COLUMN_CHANGES: { type: oracledb.STRING },
      SQL_BINDS: { type: oracledb.STRING },
    },
    ...opts
  });
}

/* ─────────────────────────────────────────────────────────────
   1. DML REPORT
   Operations: INSERT, UPDATE, DELETE
   Full audit detail: who, when, what table, SQL, status,
   risk score, sensitivity, repeat flag
───────────────────────────────────────────────────────────── */
router.get('/dml', async (req, res) => {
  let conn;
  try {
    conn = await getConnection();
    const { page, limit, offset } = paging(req);
    const binds = { limit, offset };
    const dr    = dateRange(req, binds);

    const db_user    = req.query.db_user    || null;
    const operation  = req.query.operation  || null; // INSERT | UPDATE | DELETE
    const table_name = req.query.table_name || null;
    const status     = req.query.status     || null;

    let filter = `DB_USER NOT IN ('C##DBGUARD','DB_GUARD','SYS')
                  AND OPERATION IN ('INSERT','UPDATE','DELETE')${dr}`;
    if (db_user)    { filter += ' AND DB_USER = :db_user';                               binds.db_user    = db_user; }
    if (operation)  { filter += ' AND OPERATION = :operation';                           binds.operation  = operation; }
    if (table_name) { filter += ' AND UPPER(TABLE_NAME) LIKE :table_name';               binds.table_name = `%${table_name.toUpperCase()}%`; }
    if (status)     { filter += ' AND EVENT_STATUS = :status';                           binds.status     = status; }

    const [data, cnt] = await Promise.all([
      execQuery(conn,
        `SELECT EVENT_ID, EVENT_TIME, OPERATION, SCHEMA_NAME, TABLE_NAME,
                DB_USER, CLIENT_IP, CLIENT_HOST, CLIENT_PROGRAM, OS_USER,
                TERMINAL, SESSION_ID, EVENT_STATUS, RETURN_CODE,
                SQL_REDO, SQL_UNDO, COLUMN_CHANGES,
                RISK_SCORE, IS_SENSITIVE, SENSITIVITY_LEVEL, SENSITIVITY_REASON,
                IS_REPEATED, REPEAT_COUNT, AUDIT_POLICIES, COLLECTED_AT
         FROM DBGUARD_EVENTS
         WHERE ${filter}
         ORDER BY EVENT_TIME DESC
         OFFSET :offset ROWS FETCH NEXT :limit ROWS ONLY`,
        binds),
      conn.execute(
        `SELECT COUNT(*) FROM DBGUARD_EVENTS WHERE ${filter}`,
        Object.fromEntries(Object.entries(binds).filter(([k]) => !['limit','offset'].includes(k))))
    ]);

    const rows = data.rows.map(r => ({
      ...r,
      SQL_REDO:       r.SQL_REDO       ? String(r.SQL_REDO)       : null,
      SQL_UNDO:       r.SQL_UNDO       ? String(r.SQL_UNDO)       : null,
      COLUMN_CHANGES: r.COLUMN_CHANGES ? String(r.COLUMN_CHANGES) : null,
    }));

    res.json({ report: rows, total: cnt.rows[0][0], page, limit,
               total_pages: Math.ceil(cnt.rows[0][0] / limit) });
  } catch (err) {
    console.error('[Reports v2] /dml error:', err.message);
    res.status(500).json({ error: err.message });
  } finally { if (conn) await conn.close(); }
});


/* ─────────────────────────────────────────────────────────────
   2. DDL REPORT
   Operations: CREATE TABLE, DROP TABLE, ALTER TABLE,
               CREATE INDEX, DROP INDEX, CREATE/DROP/ALTER PROCEDURE, etc.
───────────────────────────────────────────────────────────── */
router.get('/ddl', async (req, res) => {
  let conn;
  try {
    conn = await getConnection();
    const { page, limit, offset } = paging(req);
    const binds = { limit, offset };
    const dr    = dateRange(req, binds);

    const db_user   = req.query.db_user   || null;
    const operation = req.query.operation || null;
    const status    = req.query.status    || null;

    let filter = `DB_USER NOT IN ('C##DBGUARD','DB_GUARD','SYS')
                  AND OPERATION IN (
                    'CREATE TABLE','DROP TABLE','ALTER TABLE',
                    'CREATE INDEX','DROP INDEX','CREATE VIEW','DROP VIEW',
                    'CREATE PROCEDURE','DROP PROCEDURE','ALTER PROCEDURE',
                    'CREATE FUNCTION','DROP FUNCTION','ALTER FUNCTION',
                    'CREATE TRIGGER','DROP TRIGGER','ALTER TRIGGER',
                    'CREATE SEQUENCE','DROP SEQUENCE',
                    'CREATE SYNONYM','DROP SYNONYM',
                    'TRUNCATE TABLE','RENAME','COMMENT',
                    'GRANT','REVOKE'
                  )${dr}`;
    if (db_user)   { filter += ' AND DB_USER = :db_user';   binds.db_user   = db_user; }
    if (operation) { filter += ' AND OPERATION = :operation'; binds.operation = operation; }
    if (status)    { filter += ' AND EVENT_STATUS = :status'; binds.status    = status; }

    const [data, cnt] = await Promise.all([
      execQuery(conn,
        `SELECT EVENT_ID, EVENT_TIME, OPERATION, OBJECT_TYPE,
                SCHEMA_NAME, TABLE_NAME, DB_USER,
                CLIENT_IP, CLIENT_HOST, CLIENT_PROGRAM, OS_USER,
                SESSION_ID, EVENT_STATUS, RETURN_CODE,
                SQL_REDO, SYSTEM_PRIVILEGE, OBJECT_PRIVILEGES,
                AUDIT_POLICIES, RISK_SCORE, IS_SENSITIVE, COLLECTED_AT
         FROM DBGUARD_EVENTS
         WHERE ${filter}
         ORDER BY EVENT_TIME DESC
         OFFSET :offset ROWS FETCH NEXT :limit ROWS ONLY`,
        binds),
      conn.execute(
        `SELECT COUNT(*) FROM DBGUARD_EVENTS WHERE ${filter}`,
        Object.fromEntries(Object.entries(binds).filter(([k]) => !['limit','offset'].includes(k))))
    ]);

    const rows = data.rows.map(r => ({
      ...r, SQL_REDO: r.SQL_REDO ? String(r.SQL_REDO) : null
    }));

    res.json({ report: rows, total: cnt.rows[0][0], page, limit,
               total_pages: Math.ceil(cnt.rows[0][0] / limit) });
  } catch (err) {
    console.error('[Reports v2] /ddl error:', err.message);
    res.status(500).json({ error: err.message });
  } finally { if (conn) await conn.close(); }
});


/* ─────────────────────────────────────────────────────────────
   3. LOGIN / LOGOFF REPORT
   Includes auth_type, session details, return code
───────────────────────────────────────────────────────────── */
router.get('/logins', async (req, res) => {
  let conn;
  try {
    conn = await getConnection();
    const { page, limit, offset } = paging(req);
    const binds = { limit, offset };
    const dr    = dateRange(req, binds);

    const db_user = req.query.db_user || null;
    const status  = req.query.status  || null;  // SUCCESS | FAILURE
    const op_type = req.query.op_type || null;  // LOGON | LOGOFF

    let filter = `DB_USER NOT IN ('C##DBGUARD','DB_GUARD','SYS')
                  AND OPERATION IN ('LOGON','LOGOFF')${dr}`;
    if (db_user) { filter += ' AND DB_USER = :db_user';   binds.db_user = db_user; }
    if (status)  { filter += ' AND EVENT_STATUS = :status'; binds.status  = status; }
    if (op_type) { filter += ' AND OPERATION = :op_type';   binds.op_type = op_type; }

    const [data, cnt] = await Promise.all([
      execQuery(conn,
        `SELECT EVENT_ID, EVENT_TIME, OPERATION, DB_USER,
                CLIENT_IP, CLIENT_HOST, CLIENT_PROGRAM, OS_USER,
                TERMINAL, SESSION_ID, EVENT_STATUS, RETURN_CODE,
                AUTH_TYPE, GLOBAL_USER_ID, PROXY_USER,
                CLIENT_IDENTIFIER, AUDIT_POLICIES,
                RISK_SCORE, COLLECTED_AT
         FROM DBGUARD_EVENTS
         WHERE ${filter}
         ORDER BY EVENT_TIME DESC
         OFFSET :offset ROWS FETCH NEXT :limit ROWS ONLY`,
        binds),
      conn.execute(
        `SELECT COUNT(*) FROM DBGUARD_EVENTS WHERE ${filter}`,
        Object.fromEntries(Object.entries(binds).filter(([k]) => !['limit','offset'].includes(k))))
    ]);

    res.json({ report: data.rows, total: cnt.rows[0][0], page, limit,
               total_pages: Math.ceil(cnt.rows[0][0] / limit) });
  } catch (err) {
    console.error('[Reports v2] /logins error:', err.message);
    res.status(500).json({ error: err.message });
  } finally { if (conn) await conn.close(); }
});


/* ─────────────────────────────────────────────────────────────
   4. ALL ACTIVITY REPORT
   Everything — daily aggregated + row-level detail
───────────────────────────────────────────────────────────── */
router.get('/all-activity', async (req, res) => {
  let conn;
  try {
    conn = await getConnection();
    const { page, limit, offset } = paging(req);
    const binds = { limit, offset };
    const dr    = dateRange(req, binds);

    const db_user    = req.query.db_user    || null;
    const operation  = req.query.operation  || null;
    const table_name = req.query.table_name || null;
    const status     = req.query.status     || null;

    let filter = `DB_USER NOT IN ('C##DBGUARD','DB_GUARD','SYS')${dr}`;
    if (db_user)    { filter += ' AND DB_USER = :db_user';                         binds.db_user    = db_user; }
    if (operation)  { filter += ' AND OPERATION = :operation';                     binds.operation  = operation; }
    if (table_name) { filter += ' AND UPPER(TABLE_NAME) LIKE :table_name';         binds.table_name = `%${table_name.toUpperCase()}%`; }
    if (status)     { filter += ' AND EVENT_STATUS = :status';                     binds.status     = status; }

    // summary aggregation (ignores paging binds)
    const summaryBinds = Object.fromEntries(
      Object.entries(binds).filter(([k]) => !['limit','offset'].includes(k))
    );

    const [data, cnt, summary] = await Promise.all([
      execQuery(conn,
        `SELECT EVENT_ID, EVENT_TIME, OPERATION, EVENT_CATEGORY,
                SCHEMA_NAME, TABLE_NAME, OBJECT_TYPE,
                DB_USER, CLIENT_IP, CLIENT_HOST, CLIENT_PROGRAM,
                OS_USER, TERMINAL, SESSION_ID, EVENT_STATUS, RETURN_CODE,
                SQL_REDO, AUDIT_POLICIES, RISK_SCORE,
                IS_SENSITIVE, SENSITIVITY_LEVEL,
                IS_REPEATED, REPEAT_COUNT,
                FGA_POLICY_NAME, SYSTEM_PRIVILEGE, COLLECTED_AT
         FROM DBGUARD_EVENTS
         WHERE ${filter}
         ORDER BY EVENT_TIME DESC
         OFFSET :offset ROWS FETCH NEXT :limit ROWS ONLY`,
        binds),
      conn.execute(
        `SELECT COUNT(*) FROM DBGUARD_EVENTS WHERE ${filter}`,
        summaryBinds),
      conn.execute(
        `SELECT
           COUNT(*) AS TOTAL,
           SUM(CASE WHEN EVENT_STATUS='SUCCESS' THEN 1 ELSE 0 END) AS SUCCESS_CT,
           SUM(CASE WHEN EVENT_STATUS!='SUCCESS' THEN 1 ELSE 0 END) AS FAILURE_CT,
           SUM(CASE WHEN OPERATION='INSERT'  THEN 1 ELSE 0 END) AS INSERT_CT,
           SUM(CASE WHEN OPERATION='UPDATE'  THEN 1 ELSE 0 END) AS UPDATE_CT,
           SUM(CASE WHEN OPERATION='DELETE'  THEN 1 ELSE 0 END) AS DELETE_CT,
           SUM(CASE WHEN OPERATION='SELECT'  THEN 1 ELSE 0 END) AS SELECT_CT,
           SUM(CASE WHEN OPERATION IN ('LOGON','LOGOFF') THEN 1 ELSE 0 END) AS LOGIN_CT,
           SUM(CASE WHEN IS_SENSITIVE=1 THEN 1 ELSE 0 END) AS SENSITIVE_CT,
           SUM(CASE WHEN RISK_SCORE >= 70 THEN 1 ELSE 0 END) AS HIGH_RISK_CT
         FROM DBGUARD_EVENTS WHERE ${filter}`,
        summaryBinds,
        { outFormat: oracledb.OUT_FORMAT_OBJECT })
    ]);

    const rows = data.rows.map(r => ({
      ...r, SQL_REDO: r.SQL_REDO ? String(r.SQL_REDO) : null
    }));

    res.json({
      report: rows, total: cnt.rows[0][0], page, limit,
      total_pages: Math.ceil(cnt.rows[0][0] / limit),
      summary: summary.rows[0]
    });
  } catch (err) {
    console.error('[Reports v2] /all-activity error:', err.message);
    res.status(500).json({ error: err.message });
  } finally { if (conn) await conn.close(); }
});


/* ─────────────────────────────────────────────────────────────
   5. ACTIVITY BY USER REPORT
   Deep drill-down for a specific DB user
───────────────────────────────────────────────────────────── */
router.get('/user-activity', async (req, res) => {
  let conn;
  try {
    const db_user = (req.query.db_user || '').trim().toUpperCase();
    if (!db_user) return res.status(400).json({ error: 'db_user is required' });

    conn = await getConnection();
    const { page, limit, offset } = paging(req);
    const binds = { db_user, limit, offset };
    const dr    = dateRange(req, binds);

    const table_name = req.query.table_name || null;
    const operation  = req.query.operation  || null;
    const status     = req.query.status     || null;

    let filter = `DB_USER = :db_user${dr}`;
    if (table_name) { filter += ' AND UPPER(TABLE_NAME) LIKE :table_name'; binds.table_name = `%${table_name.toUpperCase()}%`; }
    if (operation)  { filter += ' AND OPERATION = :operation';              binds.operation  = operation; }
    if (status)     { filter += ' AND EVENT_STATUS = :status';              binds.status     = status; }

    const summaryBinds = Object.fromEntries(
      Object.entries(binds).filter(([k]) => !['limit','offset'].includes(k))
    );

    const [data, cnt, profile, opBreakdown, tableBreakdown] = await Promise.all([
      execQuery(conn,
        `SELECT EVENT_ID, EVENT_TIME, OPERATION, EVENT_CATEGORY,
                SCHEMA_NAME, TABLE_NAME, OBJECT_TYPE,
                CLIENT_IP, CLIENT_HOST, CLIENT_PROGRAM, OS_USER,
                TERMINAL, SESSION_ID, EVENT_STATUS, RETURN_CODE,
                SQL_REDO, COLUMN_CHANGES, AUDIT_POLICIES,
                RISK_SCORE, IS_SENSITIVE, SENSITIVITY_LEVEL, SENSITIVITY_REASON,
                IS_REPEATED, REPEAT_COUNT,
                AUTH_TYPE, FGA_POLICY_NAME, SYSTEM_PRIVILEGE, COLLECTED_AT
         FROM DBGUARD_EVENTS
         WHERE ${filter}
         ORDER BY EVENT_TIME DESC
         OFFSET :offset ROWS FETCH NEXT :limit ROWS ONLY`,
        binds),
      conn.execute(
        `SELECT COUNT(*) FROM DBGUARD_EVENTS WHERE ${filter}`, summaryBinds),
      conn.execute(
        `SELECT
           COUNT(*) AS TOTAL_EVENTS,
           SUM(CASE WHEN EVENT_STATUS='SUCCESS' THEN 1 ELSE 0 END) AS SUCCESS_CT,
           SUM(CASE WHEN EVENT_STATUS!='SUCCESS' THEN 1 ELSE 0 END) AS FAILURE_CT,
           SUM(CASE WHEN OPERATION='INSERT' THEN 1 ELSE 0 END) AS INSERT_CT,
           SUM(CASE WHEN OPERATION='UPDATE' THEN 1 ELSE 0 END) AS UPDATE_CT,
           SUM(CASE WHEN OPERATION='DELETE' THEN 1 ELSE 0 END) AS DELETE_CT,
           SUM(CASE WHEN OPERATION='SELECT' THEN 1 ELSE 0 END) AS SELECT_CT,
           SUM(CASE WHEN IS_SENSITIVE=1 THEN 1 ELSE 0 END) AS SENSITIVE_CT,
           SUM(CASE WHEN RISK_SCORE >= 70 THEN 1 ELSE 0 END) AS HIGH_RISK_CT,
           MAX(RISK_SCORE) AS MAX_RISK,
           MIN(EVENT_TIME) AS FIRST_SEEN,
           MAX(EVENT_TIME) AS LAST_SEEN,
           COUNT(DISTINCT CLIENT_HOST) AS DISTINCT_HOSTS,
           COUNT(DISTINCT SESSION_ID) AS DISTINCT_SESSIONS,
           COUNT(DISTINCT TABLE_NAME) AS DISTINCT_TABLES
         FROM DBGUARD_EVENTS WHERE ${filter}`,
        summaryBinds,
        { outFormat: oracledb.OUT_FORMAT_OBJECT }),
      conn.execute(
        `SELECT OPERATION, COUNT(*) AS CNT
         FROM DBGUARD_EVENTS WHERE ${filter}
         GROUP BY OPERATION ORDER BY CNT DESC`,
        summaryBinds,
        { outFormat: oracledb.OUT_FORMAT_OBJECT }),
      conn.execute(
        `SELECT TABLE_NAME, COUNT(*) AS CNT
         FROM DBGUARD_EVENTS WHERE ${filter} AND TABLE_NAME IS NOT NULL
         GROUP BY TABLE_NAME ORDER BY CNT DESC FETCH FIRST 15 ROWS ONLY`,
        summaryBinds,
        { outFormat: oracledb.OUT_FORMAT_OBJECT })
    ]);

    const rows = data.rows.map(r => ({
      ...r,
      SQL_REDO: r.SQL_REDO ? String(r.SQL_REDO) : null,
      COLUMN_CHANGES: r.COLUMN_CHANGES ? String(r.COLUMN_CHANGES) : null,
    }));

    res.json({
      db_user,
      report: rows, total: cnt.rows[0][0], page, limit,
      total_pages: Math.ceil(cnt.rows[0][0] / limit),
      profile: profile.rows[0],
      op_breakdown: opBreakdown.rows,
      table_breakdown: tableBreakdown.rows
    });
  } catch (err) {
    console.error('[Reports v2] /user-activity error:', err.message);
    res.status(500).json({ error: err.message });
  } finally { if (conn) await conn.close(); }
});

// Helper — distinct DB users for autocomplete
router.get('/users-list', async (req, res) => {
  let conn;
  try {
    conn = await getConnection();
    const result = await conn.execute(
      `SELECT DISTINCT DB_USER FROM DBGUARD_EVENTS
       WHERE DB_USER NOT IN ('C##DBGUARD','DB_GUARD','SYS')
         AND DB_USER IS NOT NULL
       ORDER BY DB_USER`,
      {}, { outFormat: oracledb.OUT_FORMAT_OBJECT }
    );
    res.json({ users: result.rows.map(r => r.DB_USER) });
  } catch (err) {
    res.status(500).json({ error: err.message });
  } finally { if (conn) await conn.close(); }
});


/* ─────────────────────────────────────────────────────────────
   6. DATA ACCESS (SELECT) REPORT
   SELECT operations — sensitive flag, FGA policies, row counts
───────────────────────────────────────────────────────────── */
router.get('/data-access', async (req, res) => {
  let conn;
  try {
    conn = await getConnection();
    const { page, limit, offset } = paging(req);
    const binds = { limit, offset };
    const dr    = dateRange(req, binds);

    const db_user        = req.query.db_user        || null;
    const table_name     = req.query.table_name     || null;
    const sensitive_only = req.query.sensitive_only === 'true';
    const status         = req.query.status         || null;

    let filter = `DB_USER NOT IN ('C##DBGUARD','DB_GUARD','SYS')
                  AND OPERATION = 'SELECT'${dr}`;
    if (db_user)        { filter += ' AND DB_USER = :db_user';             binds.db_user    = db_user; }
    if (table_name)     { filter += ' AND UPPER(TABLE_NAME) LIKE :table_name'; binds.table_name = `%${table_name.toUpperCase()}%`; }
    if (sensitive_only) { filter += ' AND IS_SENSITIVE = 1'; }
    if (status)         { filter += ' AND EVENT_STATUS = :status';         binds.status     = status; }

    const summaryBinds = Object.fromEntries(
      Object.entries(binds).filter(([k]) => !['limit','offset'].includes(k))
    );

    const [data, cnt, summary] = await Promise.all([
      execQuery(conn,
        `SELECT EVENT_ID, EVENT_TIME, OPERATION, SCHEMA_NAME, TABLE_NAME,
                DB_USER, CLIENT_IP, CLIENT_HOST, CLIENT_PROGRAM, OS_USER,
                SESSION_ID, EVENT_STATUS, RETURN_CODE,
                SQL_TEXT, SQL_REDO, SQL_BINDS, FGA_POLICY_NAME,
                IS_SENSITIVE, SENSITIVITY_LEVEL, SENSITIVITY_REASON,
                RISK_SCORE, AUDIT_POLICIES,
                IS_REPEATED, REPEAT_COUNT, COLLECTED_AT
         FROM DBGUARD_EVENTS
         WHERE ${filter}
         ORDER BY EVENT_TIME DESC
         OFFSET :offset ROWS FETCH NEXT :limit ROWS ONLY`,
        binds),
      conn.execute(
        `SELECT COUNT(*) FROM DBGUARD_EVENTS WHERE ${filter}`, summaryBinds),
      conn.execute(
        `SELECT
           COUNT(*) AS TOTAL_SELECTS,
           SUM(CASE WHEN IS_SENSITIVE=1 THEN 1 ELSE 0 END) AS SENSITIVE_CT,
           SUM(CASE WHEN FGA_POLICY_NAME IS NOT NULL THEN 1 ELSE 0 END) AS FGA_CT,
           SUM(CASE WHEN RISK_SCORE>=70 THEN 1 ELSE 0 END) AS HIGH_RISK_CT,
           COUNT(DISTINCT DB_USER) AS DISTINCT_USERS,
           COUNT(DISTINCT TABLE_NAME) AS DISTINCT_TABLES,
           SUM(CASE WHEN EVENT_STATUS!='SUCCESS' THEN 1 ELSE 0 END) AS FAILED_CT
         FROM DBGUARD_EVENTS WHERE ${filter}`,
        summaryBinds,
        { outFormat: oracledb.OUT_FORMAT_OBJECT })
    ]);

    const rows = data.rows.map(r => ({
      ...r,
      SQL_TEXT:  r.SQL_TEXT  ? String(r.SQL_TEXT)  : null,
      SQL_REDO:  r.SQL_REDO  ? String(r.SQL_REDO)  : null,
      SQL_BINDS: r.SQL_BINDS ? String(r.SQL_BINDS) : null,
    }));

    res.json({
      report: rows, total: cnt.rows[0][0], page, limit,
      total_pages: Math.ceil(cnt.rows[0][0] / limit),
      summary: summary.rows[0]
    });
  } catch (err) {
    console.error('[Reports v2] /data-access error:', err.message);
    res.status(500).json({ error: err.message });
  } finally { if (conn) await conn.close(); }
});


/* ─────────────────────────────────────────────────────────────
   7. FAILED LOGIN EVENTS REPORT
   STATUS != SUCCESS for LOGON operations
   Includes return_code (ORA error), auth_type
───────────────────────────────────────────────────────────── */
router.get('/failed-logins', async (req, res) => {
  let conn;
  try {
    conn = await getConnection();
    const { page, limit, offset } = paging(req);
    const binds = { limit, offset };
    const dr    = dateRange(req, binds);

    const db_user   = req.query.db_user   || null;
    const client_ip = req.query.client_ip || null;
    const host      = req.query.host      || null;

    // LOGON failures + all non-success auth events
    let filter = `EVENT_STATUS != 'SUCCESS'
                  AND OPERATION IN ('LOGON','LOGOFF','CONNECT')
                  AND DB_USER NOT IN ('C##DBGUARD','DB_GUARD')${dr}`;
    if (db_user)   { filter += ' AND DB_USER = :db_user';                    binds.db_user   = db_user; }
    if (client_ip) { filter += ' AND CLIENT_IP = :client_ip';                binds.client_ip = client_ip; }
    if (host)      { filter += ' AND UPPER(CLIENT_HOST) LIKE :host';         binds.host      = `%${host.toUpperCase()}%`; }

    const summaryBinds = Object.fromEntries(
      Object.entries(binds).filter(([k]) => !['limit','offset'].includes(k))
    );

    const [data, cnt, hotspots, byUser, byIP] = await Promise.all([
      execQuery(conn,
        `SELECT EVENT_ID, EVENT_TIME, OPERATION, DB_USER,
                CLIENT_IP, CLIENT_HOST, CLIENT_PROGRAM, OS_USER,
                TERMINAL, SESSION_ID, EVENT_STATUS, RETURN_CODE,
                AUTH_TYPE, GLOBAL_USER_ID, PROXY_USER,
                CLIENT_IDENTIFIER, AUDIT_POLICIES,
                RISK_SCORE, IS_REPEATED, REPEAT_COUNT, COLLECTED_AT
         FROM DBGUARD_EVENTS
         WHERE ${filter}
         ORDER BY EVENT_TIME DESC
         OFFSET :offset ROWS FETCH NEXT :limit ROWS ONLY`,
        binds),
      conn.execute(
        `SELECT COUNT(*) FROM DBGUARD_EVENTS WHERE ${filter}`, summaryBinds),
      // Return code hotspots (ORA errors)
      conn.execute(
        `SELECT RETURN_CODE, COUNT(*) AS CNT
         FROM DBGUARD_EVENTS WHERE ${filter} AND RETURN_CODE IS NOT NULL
         GROUP BY RETURN_CODE ORDER BY CNT DESC FETCH FIRST 10 ROWS ONLY`,
        summaryBinds,
        { outFormat: oracledb.OUT_FORMAT_OBJECT }),
      // Top failing users
      conn.execute(
        `SELECT DB_USER, COUNT(*) AS CNT
         FROM DBGUARD_EVENTS WHERE ${filter}
         GROUP BY DB_USER ORDER BY CNT DESC FETCH FIRST 10 ROWS ONLY`,
        summaryBinds,
        { outFormat: oracledb.OUT_FORMAT_OBJECT }),
      // Top attacking IPs
      conn.execute(
        `SELECT CLIENT_IP, COUNT(*) AS CNT
         FROM DBGUARD_EVENTS WHERE ${filter} AND CLIENT_IP IS NOT NULL
         GROUP BY CLIENT_IP ORDER BY CNT DESC FETCH FIRST 10 ROWS ONLY`,
        summaryBinds,
        { outFormat: oracledb.OUT_FORMAT_OBJECT })
    ]);

    res.json({
      report: data.rows, total: cnt.rows[0][0], page, limit,
      total_pages: Math.ceil(cnt.rows[0][0] / limit),
      return_code_breakdown: hotspots.rows,
      top_failing_users: byUser.rows,
      top_source_ips: byIP.rows
    });
  } catch (err) {
    console.error('[Reports v2] /failed-logins error:', err.message);
    res.status(500).json({ error: err.message });
  } finally { if (conn) await conn.close(); }
});


module.exports = router;