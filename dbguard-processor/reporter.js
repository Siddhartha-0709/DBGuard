const { v4: uuidv4 } = require('uuid');
const { getConnection } = require('./db');

async function generateDailyReport(targetDate) {
    const date = targetDate || new Date(Date.now() - 86400000);
    const dateStr = date.toISOString().split('T')[0];

    let conn;
    try {
        conn = await getConnection();

        const existing = await conn.execute(
            `SELECT REPORT_ID FROM DBGUARD_REPORTS
             WHERE REPORT_TYPE = 'DAILY'
             AND TRUNC(REPORT_DATE) = TRUNC(TO_DATE(:report_date, 'YYYY-MM-DD'))`,
            { report_date: dateStr }
        );
        if (existing.rows.length > 0) {
            console.log(`[Reporter] Daily report for ${dateStr} already exists — skipping.`);
            return null;
        }

        const stats = await conn.execute(
            `SELECT
                COUNT(*)                                                         AS TOTAL_EVENTS,
                SUM(CASE WHEN EVENT_STATUS = 'SUCCESS' THEN 1 ELSE 0 END)       AS SUCCESS_COUNT,
                SUM(CASE WHEN EVENT_STATUS = 'FAILURE' THEN 1 ELSE 0 END)       AS FAILURE_COUNT,
                SUM(CASE WHEN EVENT_CATEGORY = 'DML'         THEN 1 ELSE 0 END) AS DML_COUNT,
                SUM(CASE WHEN EVENT_CATEGORY = 'DDL'         THEN 1 ELSE 0 END) AS DDL_COUNT,
                SUM(CASE WHEN EVENT_CATEGORY = 'SESSION'     THEN 1 ELSE 0 END) AS SESSION_COUNT,
                SUM(CASE WHEN EVENT_CATEGORY = 'PRIVILEGE'   THEN 1 ELSE 0 END) AS PRIVILEGE_COUNT,
                SUM(CASE WHEN EVENT_CATEGORY = 'DATA_ACCESS' THEN 1 ELSE 0 END) AS SELECT_COUNT,
                SUM(CASE WHEN IS_SENSITIVE = 1               THEN 1 ELSE 0 END) AS SENSITIVE_COUNT
             FROM DBGUARD_EVENTS
             WHERE TRUNC(EVENT_TIME) = TRUNC(TO_DATE(:report_date, 'YYYY-MM-DD'))`,
            { report_date: dateStr },
            { outFormat: require('oracledb').OUT_FORMAT_OBJECT }
        );

        const alertStats = await conn.execute(
            `SELECT
                SUM(CASE WHEN SEVERITY = 'CRITICAL' THEN 1 ELSE 0 END) AS CRITICAL_COUNT,
                SUM(CASE WHEN SEVERITY = 'HIGH'     THEN 1 ELSE 0 END) AS HIGH_COUNT,
                SUM(CASE WHEN SEVERITY = 'MEDIUM'   THEN 1 ELSE 0 END) AS MEDIUM_COUNT,
                SUM(CASE WHEN SEVERITY = 'LOW'      THEN 1 ELSE 0 END) AS LOW_COUNT
             FROM DBGUARD_ALERTS
             WHERE TRUNC(ALERT_TIME) = TRUNC(TO_DATE(:report_date, 'YYYY-MM-DD'))`,
            { report_date: dateStr },
            { outFormat: require('oracledb').OUT_FORMAT_OBJECT }
        );

        const topUser = await conn.execute(
            `SELECT DB_USER FROM (
                SELECT DB_USER, COUNT(*) AS CNT
                FROM DBGUARD_EVENTS
                WHERE TRUNC(EVENT_TIME) = TRUNC(TO_DATE(:report_date, 'YYYY-MM-DD'))
                  AND DB_USER IS NOT NULL
                GROUP BY DB_USER ORDER BY CNT DESC
             ) WHERE ROWNUM = 1`,
            { report_date: dateStr }
        );

        const topTable = await conn.execute(
            `SELECT TABLE_NAME FROM (
                SELECT TABLE_NAME, COUNT(*) AS CNT
                FROM DBGUARD_EVENTS
                WHERE TRUNC(EVENT_TIME) = TRUNC(TO_DATE(:report_date, 'YYYY-MM-DD'))
                  AND TABLE_NAME IS NOT NULL
                GROUP BY TABLE_NAME ORDER BY CNT DESC
             ) WHERE ROWNUM = 1`,
            { report_date: dateStr }
        );

        const s = stats.rows[0];
        const a = alertStats.rows[0];
        const reportId = uuidv4();

        await conn.execute(
            `INSERT INTO DBGUARD_REPORTS (
                REPORT_ID, REPORT_TYPE, REPORT_DATE,
                TOTAL_EVENTS, SUCCESS_COUNT, FAILURE_COUNT,
                TOP_USER, TOP_TABLE,
                CRITICAL_COUNT, HIGH_COUNT, MEDIUM_COUNT, LOW_COUNT,
                DML_COUNT, DDL_COUNT, SESSION_COUNT,
                PRIVILEGE_COUNT, SELECT_COUNT, SENSITIVE_COUNT,
                GENERATED_AT
            ) VALUES (
                :id, 'DAILY', TO_DATE(:report_date, 'YYYY-MM-DD'),
                :total, :success, :failure,
                :top_user, :top_table,
                :critical, :high, :medium, :low,
                :dml, :ddl, :sessions,
                :privilege, :selects, :sensitive,
                SYSTIMESTAMP
            )`,
            {
                id:          reportId,
                report_date: dateStr,
                total:       s.TOTAL_EVENTS    || 0,
                success:     s.SUCCESS_COUNT   || 0,
                failure:     s.FAILURE_COUNT   || 0,
                top_user:    topUser.rows[0]?.[0]  || null,
                top_table:   topTable.rows[0]?.[0] || null,
                critical:    a.CRITICAL_COUNT  || 0,
                high:        a.HIGH_COUNT      || 0,
                medium:      a.MEDIUM_COUNT    || 0,
                low:         a.LOW_COUNT       || 0,
                dml:         s.DML_COUNT       || 0,
                ddl:         s.DDL_COUNT       || 0,
                sessions:    s.SESSION_COUNT   || 0,
                privilege:   s.PRIVILEGE_COUNT || 0,
                selects:     s.SELECT_COUNT    || 0,
                sensitive:   s.SENSITIVE_COUNT || 0
            }
        );
        await conn.commit();

        console.log(`[Reporter] Daily report generated for ${dateStr} — ${s.TOTAL_EVENTS} events, ${a.CRITICAL_COUNT} critical alerts.`);
        return reportId;

    } catch (err) {
        console.error('[Reporter] Error generating report:', err.message);
        return null;
    } finally {
        if (conn) await conn.close();
    }
}

// Schedules midnight report generation — called once from processor/index.js
function scheduleDailyReport() {
    function msUntilMidnight() {
        const now = new Date();
        const midnight = new Date(now);
        midnight.setHours(24, 0, 5, 0); // 00:00:05 next day — 5s buffer
        return midnight.getTime() - now.getTime();
    }

    setTimeout(async function tick() {
        await generateDailyReport();
        setTimeout(tick, msUntilMidnight()); // Reschedule for next midnight
    }, msUntilMidnight());

    console.log(`[Reporter] Daily report scheduler armed — next run in ${Math.round(msUntilMidnight() / 60000)} minutes.`);
}

module.exports = { generateDailyReport, scheduleDailyReport };