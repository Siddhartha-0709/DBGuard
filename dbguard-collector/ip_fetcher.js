// /opt/dbguard/ip_fetcher.js
// Polls DBGUARD_SESSION_IPS staging table on source Oracle 19c.
// Fetches uncollected IP session records, marks them collected.
// Also cross-references V$SESSION for live status enrichment.

const oracledb = require('oracledb');
require('dotenv').config();

async function collectIPSessions() {
    let conn;
    try {
        conn = await oracledb.getConnection({
            user:          process.env.DB_AUDIT_USER,
            password:      process.env.DB_AUDIT_PASSWORD,
            connectString: process.env.DB_CONNECT_STRING
        });

        // Fetch uncollected IP session records
        const result = await conn.execute(
            `SELECT ID, SESSION_SID, SESSION_SERIAL, DB_USER,
                    CLIENT_IP, CLIENT_HOST, CLIENT_PROGRAM,
                    OS_USER, LOGON_TIME
             FROM DBGUARD_SESSION_IPS
             WHERE IS_COLLECTED = 0
             ORDER BY LOGON_TIME ASC
             FETCH FIRST 100 ROWS ONLY`,
            {},
            { outFormat: oracledb.OUT_FORMAT_OBJECT }
        );

        if (result.rows.length === 0) return [];

        // Cross-reference V$SESSION for live status
        const sids = result.rows.map(r => r.SESSION_SID);
        let liveStatusMap = new Map();

        if (sids.length > 0) {
            try {
                // Build IN list safely — sids are numbers, not user input
                const sidList = sids.join(',');
                const vResult = await conn.execute(
                    `SELECT SID, SERIAL#, STATUS
                     FROM V$SESSION
                     WHERE SID IN (${sidList})
                       AND TYPE = 'USER'`,
                    {},
                    { outFormat: oracledb.OUT_FORMAT_OBJECT }
                );
                for (const row of vResult.rows) {
                    liveStatusMap.set(`${row.SID}|${row.SERIAL_}`, row.STATUS);
                }
            } catch (e) {
                console.warn('[IPFetcher] V$SESSION cross-ref failed (non-fatal):', e.message);
            }
        }

        // Map to clean objects
        const sessions = result.rows.map(r => ({
            source_id:      r.ID,
            session_sid:    r.SESSION_SID,
            session_serial: r.SESSION_SERIAL,
            db_user:        r.DB_USER,
            client_ip:      r.CLIENT_IP,
            client_host:    r.CLIENT_HOST,
            client_program: r.CLIENT_PROGRAM,
            os_user:        r.OS_USER,
            logon_time:     r.LOGON_TIME ? new Date(r.LOGON_TIME).toISOString() : null,
            session_status: liveStatusMap.get(`${r.SESSION_SID}|${r.SESSION_SERIAL}`) || 'DISCONNECTED'
        }));

        // Mark as collected
        const ids = result.rows.map(r => r.ID);
        await conn.execute(
            `UPDATE DBGUARD_SESSION_IPS
             SET IS_COLLECTED = 1,
                 COLLECTED_AT = SYSTIMESTAMP
             WHERE ID IN (${ids.join(',')})`,
            {}
        );
        await conn.commit();

        console.log(`[IPFetcher] Collected ${sessions.length} IP session(s).`);
        return sessions;

    } catch (err) {
        console.error('[IPFetcher] Error:', err.message);
        return [];
    } finally {
        if (conn) try { await conn.close(); } catch (e) {}
    }
}

module.exports = { collectIPSessions };