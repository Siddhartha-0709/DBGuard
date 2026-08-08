// /opt/dbguard-processor/rules.js
// Phase 2c — Major rewrite:
//   - Covers all 7 event categories: DML, DDL, SESSION, AUTH_FAILURE,
//     PRIVILEGE, SYSTEM, DATA_ACCESS
//   - AFTER_HOURS rule fixed: configurable timezone offset, not hardcoded UTC
//   - Sensitivity-aware: rules check sensitivityInfo from processor
//   - DDL rules match actual UAT operation names (not LogMiner 'DDL' generic)
//   - FAILED_LOGIN_REPEATED renamed and threshold-based
//   - applyRules now receives sensitivityInfo as second argument
//   - Rules are grouped by category for maintainability

require('dotenv').config();

// ─── TIMEZONE CONFIG ──────────────────────────────────────────────────────────
// Set BUSINESS_TZ_OFFSET in .env as UTC offset in hours (e.g. 5.5 for IST)
// Business hours are defined in local time, not UTC.
const TZ_OFFSET_HOURS = parseFloat(process.env.BUSINESS_TZ_OFFSET || '5.5'); // Default IST
const BUSINESS_HOUR_START = parseInt(process.env.BUSINESS_HOUR_START || '8');  // 8 AM local
const BUSINESS_HOUR_END = parseInt(process.env.BUSINESS_HOUR_END || '20'); // 8 PM local

function getLocalHour(eventTime) {
    const utcMs = new Date(eventTime).getTime();
    const localMs = utcMs + (TZ_OFFSET_HOURS * 60 * 60 * 1000);
    return new Date(localMs).getUTCHours();
}

function isAfterHours(eventTime) {
    const localHour = getLocalHour(eventTime);
    return localHour < BUSINESS_HOUR_START || localHour >= BUSINESS_HOUR_END;
}

// ─── RULES DEFINITION ─────────────────────────────────────────────────────────
// match(event, sensitivityInfo) — sensitivityInfo = { is_sensitive, sensitivity_level }
// sensitivityInfo is always provided — defaults to { is_sensitive: 0 } if not.

const RULES = [

    // ══════════════════════════════════════════════════════════════════════════
    // CRITICAL
    // ══════════════════════════════════════════════════════════════════════════

    {
        name: 'SENSITIVE_TABLE_MASS_DELETE',
        category: 'DML',
        severity: 'CRITICAL',
        description: 'DELETE on a sensitive/critical table detected',
        match: (e, s) =>
            e.operation === 'DELETE' && s.is_sensitive === 1
    },
    {
        name: 'SENSITIVE_TABLE_MASS_UPDATE',
        category: 'DML',
        severity: 'CRITICAL',
        description: 'UPDATE on a sensitive/critical table detected',
        match: (e, s) =>
            e.operation === 'UPDATE' && s.is_sensitive === 1 && s.sensitivity_level === 'CRITICAL'
    },
    {
        name: 'AFTER_HOURS_SENSITIVE_ACCESS',
        category: 'DML',
        severity: 'CRITICAL',
        description: `DML on sensitive table outside business hours (${BUSINESS_HOUR_START}:00–${BUSINESS_HOUR_END}:00 local)`,
        match: (e, s) =>
            ['INSERT', 'UPDATE', 'DELETE'].includes(e.operation) &&
            s.is_sensitive === 1 &&
            e.event_time &&
            isAfterHours(e.event_time)
    },
    {
        name: 'AFTER_HOURS_DDL',
        category: 'DDL',
        severity: 'CRITICAL',
        description: `DDL operation outside business hours`,
        match: (e) =>
            e.event_category === 'DDL' &&
            e.event_time &&
            isAfterHours(e.event_time)
    },
    {
        name: 'DB_SHUTDOWN',
        category: 'SYSTEM',
        severity: 'CRITICAL',
        description: 'Database shutdown detected',
        match: (e) =>
            e.event_category === 'SYSTEM' &&
            e.operation && e.operation.toUpperCase().includes('SHUTDOWN')
    },
    {
        name: 'ALTER_SYSTEM',
        category: 'SYSTEM',
        severity: 'CRITICAL',
        description: 'ALTER SYSTEM command executed — potential configuration tampering',
        match: (e) =>
            e.operation && e.operation.toUpperCase() === 'ALTER SYSTEM'
    },
    {
        name: 'AUDIT_POLICY_CHANGED',
        category: 'SYSTEM',
        severity: 'CRITICAL',
        description: 'Audit policy modified — potential audit evasion attempt',
        match: (e) =>
            e.operation && ['AUDIT', 'NOAUDIT'].includes(e.operation.toUpperCase())
    },
    {
        name: 'FAILED_LOGIN_BRUTE_FORCE',
        category: 'AUTH',
        severity: 'CRITICAL',
        description: 'Repeated failed login attempts — possible brute-force attack',
        match: (e) =>
            e.event_category === 'AUTH_FAILURE' &&
            e.is_repeated === true &&
            e.repeat_count >= 3
    },
    {
        name: 'PRIVILEGE_ESCALATION',
        category: 'PRIVILEGE',
        severity: 'CRITICAL',
        description: 'DBA or ALL PRIVILEGES grant detected',
        match: (e) =>
            e.event_category === 'PRIVILEGE' &&
            e.operation && e.operation.toUpperCase() === 'GRANT' &&
            e.sql_text && (
                e.sql_text.toUpperCase().includes('DBA') ||
                e.sql_text.toUpperCase().includes('ALL PRIVILEGES') ||
                e.sql_text.toUpperCase().includes('SYSDBA') ||
                e.sql_text.toUpperCase().includes('SYSOPER')
            )
    },
    {
        name: 'SELECT_ON_CRITICAL_TABLE',
        category: 'DATA_ACCESS',
        severity: 'CRITICAL',
        description: 'SELECT on CRITICAL sensitivity table via FGA',
        match: (e, s) =>
            e.event_category === 'DATA_ACCESS' &&
            s.is_sensitive === 1 &&
            s.sensitivity_level === 'CRITICAL'
    },
    {
        name: 'DROP_TABLE_SENSITIVE',
        category: 'DDL',
        severity: 'CRITICAL',
        description: 'DROP TABLE on a sensitive object',
        match: (e, s) =>
            e.operation && e.operation.toUpperCase() === 'DROP TABLE' &&
            s.is_sensitive === 1
    },

    {
        name: 'SUSPICIOUS_HIGH_VALUE_UPDATE',
        category: 'DML',
        severity: 'HIGH',
        description: 'Suspiciously high numeric value set in UPDATE — possible data manipulation',
        match: (e) => {
            if (e.operation !== 'UPDATE') return false;
            const sql = (e.sql_text || e.sql_redo || '');
            return /=\s*'?9{5,}'?/.test(sql) || /=\s*'?\d{6,}'?/.test(sql);
        }
    },

    // ══════════════════════════════════════════════════════════════════════════
    // HIGH
    // ══════════════════════════════════════════════════════════════════════════

    {
        name: 'DROP_TABLE',
        category: 'DDL',
        severity: 'HIGH',
        description: 'Table dropped',
        match: (e) =>
            e.operation && e.operation.toUpperCase() === 'DROP TABLE'
    },
    {
        name: 'ALTER_TABLE',
        category: 'DDL',
        severity: 'HIGH',
        description: 'Table structure altered',
        match: (e) =>
            e.operation && e.operation.toUpperCase() === 'ALTER TABLE'
    },
    {
        name: 'TRUNCATE_TABLE',
        category: 'DDL',
        severity: 'HIGH',
        description: 'Table truncated — all rows deleted without undo',
        match: (e) =>
            e.operation && e.operation.toUpperCase() === 'TRUNCATE TABLE'
    },
    {
        name: 'DROP_PROCEDURE_OR_TRIGGER',
        category: 'DDL',
        severity: 'HIGH',
        description: 'Stored procedure or trigger dropped',
        match: (e) =>
            e.operation && (
                e.operation.toUpperCase().startsWith('DROP PROCEDURE') ||
                e.operation.toUpperCase().startsWith('DROP TRIGGER') ||
                e.operation.toUpperCase().startsWith('DROP FUNCTION') ||
                e.operation.toUpperCase().startsWith('DROP PACKAGE')
            )
    },
    {
        name: 'NEW_USER_CREATED',
        category: 'PRIVILEGE',
        severity: 'HIGH',
        description: 'New database user created',
        match: (e) =>
            e.operation && e.operation.toUpperCase() === 'CREATE USER'
    },
    {
        name: 'USER_DROPPED',
        category: 'PRIVILEGE',
        severity: 'HIGH',
        description: 'Database user dropped',
        match: (e) =>
            e.operation && e.operation.toUpperCase() === 'DROP USER'
    },
    {
        name: 'PRIVILEGE_GRANT',
        category: 'PRIVILEGE',
        severity: 'HIGH',
        description: 'Privilege GRANT detected',
        match: (e) =>
            e.event_category === 'PRIVILEGE' &&
            e.operation && e.operation.toUpperCase() === 'GRANT'
    },
    {
        name: 'PRIVILEGE_REVOKE',
        category: 'PRIVILEGE',
        severity: 'HIGH',
        description: 'Privilege REVOKE detected',
        match: (e) =>
            e.event_category === 'PRIVILEGE' &&
            e.operation && e.operation.toUpperCase() === 'REVOKE'
    },
    {
        name: 'SENSITIVE_TABLE_INSERT',
        category: 'DML',
        severity: 'HIGH',
        description: 'INSERT into a sensitive table',
        match: (e, s) =>
            e.operation === 'INSERT' && s.is_sensitive === 1
    },
    {
        name: 'SELECT_ON_HIGH_TABLE',
        category: 'DATA_ACCESS',
        severity: 'HIGH',
        description: 'SELECT on HIGH sensitivity table via FGA',
        match: (e, s) =>
            e.event_category === 'DATA_ACCESS' &&
            s.is_sensitive === 1 &&
            s.sensitivity_level === 'HIGH'
    },
    {
        name: 'FAILED_LOGIN',
        category: 'AUTH',
        severity: 'HIGH',
        description: 'Failed login attempt',
        match: (e) =>
            e.event_category === 'AUTH_FAILURE'
    },
    {
        name: 'AFTER_HOURS_DML',
        category: 'DML',
        severity: 'HIGH',
        description: `DML operation outside business hours (non-sensitive table)`,
        match: (e, s) =>
            ['INSERT', 'UPDATE', 'DELETE'].includes(e.operation) &&
            s.is_sensitive !== 1 &&
            e.event_time &&
            isAfterHours(e.event_time)
    },
    {
        name: 'PROXY_USER_DML',
        category: 'DML',
        severity: 'HIGH',
        description: 'DML executed via proxy user — elevated monitoring required',
        match: (e) =>
            ['INSERT', 'UPDATE', 'DELETE'].includes(e.operation) &&
            e.proxy_user !== null && e.proxy_user !== undefined
    },
    {
        name: 'DB_STARTUP',
        category: 'SYSTEM',
        severity: 'HIGH',
        description: 'Database startup detected',
        match: (e) =>
            e.event_category === 'SYSTEM' &&
            e.operation && e.operation.toUpperCase().includes('STARTUP')
    },
    {
        name: 'ALTER_DATABASE',
        category: 'SYSTEM',
        severity: 'HIGH',
        description: 'ALTER DATABASE command executed',
        match: (e) =>
            e.operation && e.operation.toUpperCase() === 'ALTER DATABASE'
    },

    // ══════════════════════════════════════════════════════════════════════════
    // MEDIUM
    // ══════════════════════════════════════════════════════════════════════════

    {
        name: 'CREATE_TABLE',
        category: 'DDL',
        severity: 'MEDIUM',
        description: 'New table created in monitored database',
        match: (e) =>
            e.operation && e.operation.toUpperCase() === 'CREATE TABLE'
    },
    {
        name: 'CREATE_PROCEDURE_OR_TRIGGER',
        category: 'DDL',
        severity: 'MEDIUM',
        description: 'Stored procedure or trigger created/modified',
        match: (e) =>
            e.operation && (
                e.operation.toUpperCase().startsWith('CREATE PROCEDURE') ||
                e.operation.toUpperCase().startsWith('CREATE TRIGGER') ||
                e.operation.toUpperCase().startsWith('CREATE FUNCTION') ||
                e.operation.toUpperCase().startsWith('CREATE PACKAGE') ||
                e.operation.toUpperCase().startsWith('ALTER PROCEDURE') ||
                e.operation.toUpperCase().startsWith('ALTER TRIGGER')
            )
    },
    {
        name: 'ALTER_USER',
        category: 'PRIVILEGE',
        severity: 'MEDIUM',
        description: 'User account modified (password change, lock, profile)',
        match: (e) =>
            e.operation && e.operation.toUpperCase() === 'ALTER USER'
    },
    {
        name: 'UNKNOWN_PROGRAM_DML',
        category: 'DML',
        severity: 'MEDIUM',
        description: 'DML from unrecognized client application',
        match: (e) => {
            if (!e.client_program) return false;
            if (!['INSERT', 'UPDATE', 'DELETE'].includes(e.operation)) return false;
            const prog = e.client_program.toLowerCase();
            const KNOWN = ['sqlplus', 'jdbc', 'node', 'python', 'oracle', 'toad',
                'sql developer', 'sqldeveloper', 'apex', 'forms', 'reports'];
            return !KNOWN.some(k => prog.includes(k));
        }
    },
    {
        name: 'LARGE_TRANSACTION_AMOUNT',
        category: 'DML',
        severity: 'MEDIUM',
        description: 'Transaction with large monetary amount detected',
        match: (e) => {
            // Only apply to tables that look financial
            if (!e.table_name) return false;
            const tbl = e.table_name.toUpperCase();
            if (!['TRANSACTIONS', 'PAYMENTS', 'INVOICES', 'ORDERS',
                'LEDGER', 'JOURNAL', 'ACCOUNTS'].includes(tbl)) return false;
            if (!e.sql_text && !e.sql_redo) return false;
            const sql = (e.sql_text || e.sql_redo || '');
            // Look for AMOUNT/VALUE/TOTAL columns with large numbers
            const amountMatch = sql.match(/(?:AMOUNT|VALUE|TOTAL|PRICE)\s*[=,]\s*'?(\d+(?:\.\d+)?)'?/gi);
            if (!amountMatch) return false;
            return amountMatch.some(m => {
                const num = parseFloat(m.match(/[\d.]+/)[0]);
                return num > 100000;
            });
        }
    },
    {
        name: 'SELECT_ON_MEDIUM_TABLE',
        category: 'DATA_ACCESS',
        severity: 'MEDIUM',
        description: 'SELECT on MEDIUM sensitivity table via FGA',
        match: (e, s) =>
            e.event_category === 'DATA_ACCESS' &&
            s.is_sensitive === 1 &&
            s.sensitivity_level === 'MEDIUM'
    },
    {
        name: 'BULK_DML_REPEATED',
        category: 'DML',
        severity: 'MEDIUM',
        description: 'Same DML repeated many times in short window — possible bulk operation',
        match: (e) =>
            ['INSERT', 'UPDATE', 'DELETE'].includes(e.operation) &&
            e.is_repeated === true &&
            e.repeat_count >= 10
    },
    {
        name: 'DATABASE_LINK_CREATED',
        category: 'DDL',
        severity: 'MEDIUM',
        description: 'Database link created — data exfiltration risk',
        match: (e) =>
            e.operation && e.operation.toUpperCase().includes('DATABASE LINK')
    },

    // ══════════════════════════════════════════════════════════════════════════
    // LOW
    // ══════════════════════════════════════════════════════════════════════════

    {
        name: 'SUCCESSFUL_LOGIN',
        category: 'SESSION',
        severity: 'LOW',
        description: 'Successful login recorded',
        match: (e) =>
            e.event_category === 'SESSION' &&
            e.operation === 'LOGON' &&
            e.event_status === 'SUCCESS'
    },
    {
        name: 'USER_LOGOFF',
        category: 'SESSION',
        severity: 'LOW',
        description: 'User session ended',
        match: (e) =>
            e.event_category === 'SESSION' &&
            e.operation === 'LOGOFF'
    },
    {
        name: 'NON_SENSITIVE_INSERT',
        category: 'DML',
        severity: 'LOW',
        description: 'INSERT into non-sensitive table',
        match: (e, s) =>
            e.operation === 'INSERT' && s.is_sensitive !== 1
    },
    {
        name: 'NON_SENSITIVE_UPDATE',
        category: 'DML',
        severity: 'LOW',
        description: 'UPDATE on non-sensitive table',
        match: (e, s) =>
            e.operation === 'UPDATE' && s.is_sensitive !== 1
    },
    {
        name:        'NON_SENSITIVE_DELETE',
        category:    'DML',
        severity:    'LOW',
        description: 'DELETE on non-sensitive table',
        match: (e, s) =>
            e.operation === 'DELETE' && s.is_sensitive !== 1
    },

];

// ─── SEVERITY ORDER ───────────────────────────────────────────────────────────

const SEVERITY_ORDER = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };

// ─── APPLY RULES ──────────────────────────────────────────────────────────────
// sensitivityInfo: { is_sensitive, sensitivity_level, sensitivity_reason }
// Defaults to not-sensitive if not provided.

function applyRules(event, sensitivityInfo = { is_sensitive: 0, sensitivity_level: null }) {
    const hits = [];

    for (const rule of RULES) {
        try {
            if (rule.match(event, sensitivityInfo)) {
                hits.push({
                    rule_name: rule.name,
                    rule_category: rule.category,
                    severity: rule.severity,
                    description: rule.description
                });
            }
        } catch (e) {
            // Rule evaluation errors are silent — malformed event shouldn't crash processing
        }
    }

    if (hits.length === 0) return null;

    // Sort by severity — highest first
    hits.sort((a, b) =>
        (SEVERITY_ORDER[b.severity] || 0) - (SEVERITY_ORDER[a.severity] || 0)
    );

    return {
        hits,
        top_severity: hits[0].severity,
        top_rule: hits[0].rule_name,
        top_description: hits[0].description
    };
}

// ─── AI GATE ──────────────────────────────────────────────────────────────────
// Only CRITICAL and HIGH events go to AI.
// Repeated events get rule-fallback alert instead (set in processor.js).

function shouldSendToAI(ruleResult) {
    if (!ruleResult) return false;
    return ['CRITICAL', 'HIGH'].includes(ruleResult.top_severity);
}

module.exports = { applyRules, shouldSendToAI, isAfterHours };
