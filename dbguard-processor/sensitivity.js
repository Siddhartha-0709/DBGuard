// /opt/dbguard-processor/sensitivity.js
// Phase 2a — Sensitive object registry, auto-detection, and FGA management.
//
// Three layers:
//   Layer 1 — Static registry (DBGUARD_SENSITIVE_OBJECTS in ATP)
//             Admin-defined. Loaded at startup, refreshed every 5 minutes.
//   Layer 2 — Column-name heuristic
//             When a new table is first seen, its columns are checked against
//             sensitivity patterns. Matches are auto-registered.
//   Layer 3 — FGA policy management
//             Sensitive tables get FGA policies installed on the SOURCE Oracle DB
//             so SELECT events on sensitive columns are captured in UAT.
//
// The collector's audit_fetcher already captures FGA events — this module
// ensures the FGA policies exist to generate those events.

const { v4: uuidv4 } = require('uuid');
const oracledb = require('oracledb');
require('dotenv').config();

// ─── SENSITIVITY PATTERNS ─────────────────────────────────────────────────────
// Ordered by severity — CRITICAL checked first, stops at first match.
// Patterns are matched against column names from ALL_TAB_COLUMNS.

const SENSITIVE_COLUMN_PATTERNS = {
    CRITICAL: [
        // Identity documents
        /^ssn$/i, /social.?sec/i, /passport.?(no|num|number|id)?/i,
        /aadhar/i, /aadhaar/i, /national.?id/i, /govt.?id/i,
        // Financial identifiers
        /credit.?card/i, /card.?num/i, /card.?no/i, /cvv/i, /cvc/i,
        /pan.?(no|num|number)?/i, /iban/i, /swift/i, /routing.?num/i,
        /account.?(no|num|number)/i, /bank.?account/i,
        // Biometric
        /biometric/i, /fingerprint/i, /retina/i, /facial/i
    ],
    HIGH: [
        // Compensation
        /^salary$/i, /^wage$/i, /^wages$/i, /compensation/i,
        /^bonus$/i, /^ctc$/i, /annual.?pay/i,
        // Credentials
        /password/i, /passwd/i, /pwd/i, /^secret$/i,
        /api.?key/i, /auth.?token/i, /access.?token/i,
        /private.?key/i, /encryption.?key/i,
        // Personal
        /date.?of.?birth/i, /^dob$/i, /birth.?date/i, /birth.?day/i,
        /^email/i, /email.?addr/i, /e.?mail/i,
        /phone/i, /mobile/i, /cell.?num/i, /contact.?num/i,
        /home.?address/i, /postal.?addr/i, /mailing.?addr/i,
        // Health
        /medical/i, /diagnosis/i, /prescription/i, /health/i,
        /patient/i, /clinical/i, /disease/i, /treatment/i
    ],
    MEDIUM: [
        // Partial identity
        /^name$/i, /first.?name/i, /last.?name/i, /full.?name/i,
        /^gender$/i, /^sex$/i, /religion/i, /race$/i, /ethnicity/i,
        /nationality/i, /marital/i,
        // Financial values
        /^income$/i, /^balance$/i, /^amount$/i, /net.?worth/i,
        /transaction.?amount/i, /payment.?amount/i,
        // Network
        /ip.?address/i, /ip.?addr/i, /mac.?address/i,
        // Location
        /^latitude$/i, /^longitude$/i, /geo.?location/i, /coordinates/i
    ]
};

// ─── IN-MEMORY REGISTRY ───────────────────────────────────────────────────────
// Loaded from DBGUARD_SENSITIVE_OBJECTS at startup and refreshed periodically.
// Key: "SCHEMA|TABLE" (uppercase)
// Value: { sensitivity, reason, columns[] }

let sensitiveRegistry = new Map();
let lastRegistryLoad = 0;
const REGISTRY_REFRESH_MS = 5 * 60 * 1000; // refresh every 5 minutes

// Tables we've already checked for column heuristics — avoid re-querying
const checkedTables = new Set();

// ─── REGISTRY LOAD ────────────────────────────────────────────────────────────

async function loadSensitiveRegistry(atpConn) {
    try {
        const result = await atpConn.execute(
            `SELECT SCHEMA_NAME, OBJECT_NAME, SENSITIVITY, REASON, SENSITIVE_COLUMNS
             FROM DBGUARD_SENSITIVE_OBJECTS
             WHERE IS_ACTIVE = 1`,
            {},
            { outFormat: oracledb.OUT_FORMAT_OBJECT }
        );

        sensitiveRegistry.clear();
        for (const r of result.rows) {
            const key = `${r.SCHEMA_NAME}|${r.OBJECT_NAME}`.toUpperCase();
            sensitiveRegistry.set(key, {
                sensitivity: r.SENSITIVITY,
                reason: r.REASON || null,
                columns: r.SENSITIVE_COLUMNS ? r.SENSITIVE_COLUMNS.split(',') : []
            });
        }

        lastRegistryLoad = Date.now();
        console.log(`[Sensitivity] Registry loaded: ${sensitiveRegistry.size} sensitive object(s).`);
    } catch (err) {
        console.error('[Sensitivity] Failed to load registry:', err.message);
        // Non-fatal — continue with whatever is in memory
    }
}

async function refreshRegistryIfStale(atpConn) {
    if (Date.now() - lastRegistryLoad > REGISTRY_REFRESH_MS) {
        await loadSensitiveRegistry(atpConn);
    }
}

// ─── COLUMN HEURISTIC ─────────────────────────────────────────────────────────
// Queries ALL_TAB_COLUMNS on the SOURCE Oracle DB for a table we haven't seen before.
// Returns { sensitivity, matchedColumns } or null if no sensitive columns found.

function checkColumnSensitivity(columnNames) {
    let highestLevel = null;
    const matchedColumns = { CRITICAL: [], HIGH: [], MEDIUM: [] };

    for (const col of columnNames) {
        for (const [level, patterns] of Object.entries(SENSITIVE_COLUMN_PATTERNS)) {
            if (patterns.some(p => p.test(col))) {
                matchedColumns[level].push(col);
                if (!highestLevel ||
                    Object.keys(SENSITIVE_COLUMN_PATTERNS).indexOf(level) <
                    Object.keys(SENSITIVE_COLUMN_PATTERNS).indexOf(highestLevel)) {
                    highestLevel = level;
                }
                break; // One match per column is enough
            }
        }
    }

    if (!highestLevel) return null;

    // Flatten all matched columns — used for FGA column list
    const allMatched = [
        ...matchedColumns.CRITICAL,
        ...matchedColumns.HIGH,
        ...matchedColumns.MEDIUM
    ];

    return {
        sensitivity: highestLevel,
        matchedColumns: allMatched,
        reason: buildReason(matchedColumns)
    };
}

function buildReason(matchedColumns) {
    const parts = [];
    if (matchedColumns.CRITICAL.length > 0)
        parts.push(`CRITICAL columns: ${matchedColumns.CRITICAL.join(', ')}`);
    if (matchedColumns.HIGH.length > 0)
        parts.push(`HIGH columns: ${matchedColumns.HIGH.join(', ')}`);
    if (matchedColumns.MEDIUM.length > 0)
        parts.push(`MEDIUM columns: ${matchedColumns.MEDIUM.join(', ')}`);
    return parts.join(' | ');
}

// ─── AUTO-DETECT AND REGISTER ─────────────────────────────────────────────────
// Called when we see a table for the first time.
// Queries source DB for columns, runs heuristic, registers if sensitive.

async function autoDetectAndRegister(schemaName, tableName, sourceConn, atpConn) {

    // Skip if table name contains $ — Oracle internal objects
    if (tableName.includes('$') || schemaName.includes('$')) return;


    const SKIP_SCHEMAS = new Set([
        'SYS', 'SYSTEM', 'AUDSYS', 'DBSNMP', 'OUTLN',
        'APPQOSSYS', 'ORACLE_OCM', 'XDB', 'WMSYS',
        'MDSYS', 'CTXSYS', 'ORDDATA', 'LBACSYS'
    ]);

    if (SKIP_SCHEMAS.has(schemaName?.toUpperCase())) return;

    // Strip any schema prefix that leaked into tableName (e.g. "APPUSER.EMPLOYEES")
    if (tableName.includes('.')) {
        const parts = tableName.split('.');
        schemaName = parts[0].toUpperCase();
        tableName = parts[1].toUpperCase();
    }

    // Strip quotes
    schemaName = schemaName.replace(/"/g, '').toUpperCase();
    tableName = tableName.replace(/"/g, '').toUpperCase();

    const cacheKey = `${schemaName}|${tableName}`.toUpperCase();
    if (checkedTables.has(cacheKey)) return;
    checkedTables.add(cacheKey);

    try {
        // Query column names from source Oracle DB
           const result = await sourceConn.execute(
            `SELECT COLUMN_NAME
             FROM ALL_TAB_COLUMNS
             WHERE OWNER      = :owner_name
               AND TABLE_NAME = :table_name
             ORDER BY COLUMN_ID`,
            { owner_name: schemaName.toUpperCase(), table_name: tableName.toUpperCase() }
        );

        if (result.rows.length === 0) return; // Table not accessible or doesn't exist

        const columnNames = result.rows.map(r => r[0]);
        const detection = checkColumnSensitivity(columnNames);

        if (!detection) return; // No sensitive columns detected

        console.log(
            `[Sensitivity] Auto-detected sensitive table: ${schemaName}.${tableName} ` +
            `(${detection.sensitivity}) — ${detection.reason}`
        );

        // Register in DBGUARD_SENSITIVE_OBJECTS
        await atpConn.execute(
            `INSERT INTO DBGUARD_SENSITIVE_OBJECTS
                (ID, SCHEMA_NAME, OBJECT_NAME, SENSITIVITY, REASON,
                 SENSITIVE_COLUMNS, DETECTION_METHOD, ADDED_BY, IS_ACTIVE)
             VALUES
                (:id, :schema, :table, :sensitivity, :reason,
                 :cols, 'AUTO_DETECTED', 'DBGUARD_SYSTEM', 1)`,
            {
                id: uuidv4(),
                schema: schemaName.toUpperCase(),
                table: tableName.toUpperCase(),
                sensitivity: detection.sensitivity,
                reason: detection.reason,
                cols: detection.matchedColumns.join(',')
            }
        );
        await atpConn.commit();

        // Update in-memory registry immediately
        sensitiveRegistry.set(cacheKey, {
            sensitivity: detection.sensitivity,
            reason: detection.reason,
            columns: detection.matchedColumns
        });

        // Install FGA policy on source DB for SELECT capture
        await installFGAPolicy(sourceConn, schemaName, tableName, detection.matchedColumns);

    } catch (err) {
        // Non-fatal — detection failure doesn't block event processing
        if (err.message.includes('ORA-00001') || err.message.includes('unique constraint')) {
            // Already registered — just update in-memory registry
            console.log(`[Sensitivity] ${schemaName}.${tableName} already in registry.`);
        } else {
            console.error(
                `[Sensitivity] Auto-detect failed for ${schemaName}.${tableName}:`,
                err.message
            );
        }
    }
}

// ─── FGA POLICY INSTALLER ─────────────────────────────────────────────────────
// Installs Oracle Fine-Grained Audit policy on the SOURCE DB.
// FGA captures SELECT events on sensitive columns → these appear in UAT
// with FGA_POLICY_NAME populated.
//
// Connection must be to the PDB (not CDB) with EXECUTE privilege on DBMS_FGA.
// The DBGuard monitoring user (c##dbguard) needs: EXECUTE ON DBMS_FGA

async function installFGAPolicy(sourceConn, schemaName, tableName, sensitiveColumns) {
    // Oracle FGA policy name: max 30 chars, uppercase
    const policyName = `DBGUARD_${tableName}`.toUpperCase().substring(0, 30);

    try {
        // Drop existing policy first (idempotent re-install)
        try {
            await sourceConn.execute(
                `BEGIN
                    DBMS_FGA.DROP_POLICY(
                        object_schema => :schema,
                        object_name   => :table,
                        policy_name   => :policy
                    );
                 END;`,
                { schema: schemaName, table: tableName, policy: policyName }
            );
        } catch (e) {
            // ORA-28102: policy does not exist — fine, continue
            if (!e.message.includes('ORA-28102')) throw e;
        }

        // Limit FGA audit_column to max 10 columns (Oracle limit)
        const fgaCols = sensitiveColumns.slice(0, 10).join(',');

        await sourceConn.execute(
            `BEGIN
                DBMS_FGA.ADD_POLICY(
                    object_schema    => :schema,
                    object_name      => :table,
                    policy_name      => :policy,
                    audit_condition  => NULL,
                    audit_column     => :cols,
                    statement_types  => 'SELECT',
                    enable           => TRUE,
                    audit_trail      => DBMS_FGA.DB + DBMS_FGA.EXTENDED
                );
             END;`,
            {
                schema: schemaName,
                table: tableName,
                policy: policyName,
                cols: fgaCols
            }
        );

        console.log(
            `[Sensitivity] FGA policy installed: ${policyName} ` +
            `on ${schemaName}.${tableName} (columns: ${fgaCols})`
        );

    } catch (err) {
        console.error(
            `[Sensitivity] FGA install failed for ${schemaName}.${tableName}:`,
            err.message
        );
        // Non-fatal — DML/DDL events still captured, just not SELECT
    }
}

// ─── RUNTIME SENSITIVITY CHECK ────────────────────────────────────────────────
// Called for every event in processor.js.
// Returns enriched sensitivity fields to merge into the event before DB insert.

function checkEventSensitivity(event) {
    // FGA events are always sensitive — policy only fires on sensitive columns
    if (event.fga_policy_name) {
        return {
            is_sensitive: 1,
            sensitivity_level: 'HIGH',
            sensitivity_reason: `FGA policy triggered: ${event.fga_policy_name}`
        };
    }

    if (!event.schema_name || !event.table_name) {
        return { is_sensitive: 0, sensitivity_level: null, sensitivity_reason: null };
    }

    const key = `${event.schema_name}|${event.table_name}`.toUpperCase();
    const entry = sensitiveRegistry.get(key);

    if (entry) {
        return {
            is_sensitive: 1,
            sensitivity_level: entry.sensitivity,
            sensitivity_reason: entry.reason
        };
    }

    return { is_sensitive: 0, sensitivity_level: null, sensitivity_reason: null };
}

// ─── EXPORTS ──────────────────────────────────────────────────────────────────

module.exports = {
    loadSensitiveRegistry,
    refreshRegistryIfStale,
    autoDetectAndRegister,
    checkEventSensitivity,
    installFGAPolicy
};