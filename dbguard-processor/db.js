// /opt/dbguard-processor/db.js
// Phase 1f — Rewritten:
//   - DBGUARD_EVENTS expanded with all new UAT fields
//   - ENTRY_ID unique constraint prevents duplicate inserts on collector restart
//   - Indexes on all dashboard query columns
//   - DBGUARD_SESSIONS table for session-level correlation
//   - DBGUARD_REPORTS table stays (Phase 4 will populate it)

const oracledb = require('oracledb');
oracledb.fetchAsString = [oracledb.CLOB]; // Auto-convert all CLOBs to string
require('dotenv').config();

let pool = null;

// ─── DDL STATEMENTS ───────────────────────────────────────────────────────────
// Each wrapped in BEGIN/EXCEPTION so startup is idempotent.
// -942 = table not found (for ALTER on missing table, safe to ignore)
// -955 = name already used (CREATE on existing table, safe to ignore)
// -1430 = column already exists (ALTER ADD on existing column, safe to ignore)

const SCHEMA_DDL = [

    // ── DBGUARD_EVENTS ────────────────────────────────────────────────────────
    // Primary audit event store. Every event from every source lands here.
    `BEGIN
        EXECUTE IMMEDIATE '
            CREATE TABLE DBGUARD_EVENTS (
                EVENT_ID            VARCHAR2(36)    PRIMARY KEY,
                ENTRY_ID            NUMBER,
                SOURCE              VARCHAR2(30),
                EVENT_CATEGORY      VARCHAR2(20),
                EVENT_TIME          TIMESTAMP,
                OPERATION           VARCHAR2(100),
                SCHEMA_NAME         VARCHAR2(100),
                TABLE_NAME          VARCHAR2(200),
                OBJECT_TYPE         VARCHAR2(50),
                DB_USER             VARCHAR2(100),
                OS_USER             VARCHAR2(100),
                CLIENT_IP           VARCHAR2(100),
                CLIENT_HOST         VARCHAR2(200),
                CLIENT_PROGRAM      VARCHAR2(200),
                CLIENT_IDENTIFIER   VARCHAR2(200),
                PROXY_USER          VARCHAR2(100),
                AUTH_TYPE           VARCHAR2(200),
                GLOBAL_USER_ID      VARCHAR2(200),
                EVENT_STATUS        VARCHAR2(10),
                RETURN_CODE         NUMBER,
                SQL_REDO            CLOB,
                SQL_UNDO            CLOB,
                SQL_TEXT            CLOB,
                SQL_BINDS           CLOB,
                AUDIT_POLICIES      VARCHAR2(500),
                FGA_POLICY_NAME     VARCHAR2(100),
                SESSION_ID          VARCHAR2(100),
                SCN                 NUMBER,
                SYSTEM_PRIVILEGE    VARCHAR2(200),
                OBJECT_PRIVILEGES   VARCHAR2(500),
                COLUMN_CHANGES      CLOB,
                IS_SENSITIVE        NUMBER(1)   DEFAULT 0,
                IS_REPEATED         NUMBER(1)   DEFAULT 0,
                REPEAT_COUNT        NUMBER      DEFAULT 1,
                RISK_SCORE          NUMBER(3)   DEFAULT 0,
                COLLECTED_AT        TIMESTAMP   DEFAULT SYSTIMESTAMP
            )
        ';
    EXCEPTION
        WHEN OTHERS THEN
            IF SQLCODE = -955 THEN NULL; ELSE RAISE; END IF;
    END;`,

    // Drop old single-column ENTRY_ID unique index if it still exists from previous deploys.
    // ENTRY_ID alone is NOT unique — Oracle reuses low values across sessions/audit files.
    // -1418 = index does not exist (safe to ignore)
    // -2429 = cannot drop index used for enforcement of unique constraint
    `BEGIN
        EXECUTE IMMEDIATE 'DROP INDEX UQ_EVENTS_ENTRY_ID';
    EXCEPTION
        WHEN OTHERS THEN
            IF SQLCODE IN (-1418, -955, -942) THEN NULL; ELSE RAISE; END IF;
    END;`,

    // Composite unique index: ENTRY_ID + SESSION_ID is the true natural key from UAT.
    // Same session cannot produce two rows with the same entry_id.
    // NULL SESSION_IDs are excluded automatically by Oracle unique index semantics.
    `BEGIN
        EXECUTE IMMEDIATE '
            CREATE UNIQUE INDEX UQ_EVENTS_ENTRY_SESSION
            ON DBGUARD_EVENTS (ENTRY_ID, SESSION_ID)
        ';
    EXCEPTION
        WHEN OTHERS THEN
            IF SQLCODE = -955 THEN NULL; ELSE RAISE; END IF;
    END;`,

    // ── Indexes for dashboard query performance ────────────────────────────────
    `BEGIN EXECUTE IMMEDIATE 'CREATE INDEX IDX_EVENTS_TIME     ON DBGUARD_EVENTS(EVENT_TIME DESC)';
     EXCEPTION WHEN OTHERS THEN IF SQLCODE = -955 THEN NULL; ELSE RAISE; END IF; END;`,

    `BEGIN EXECUTE IMMEDIATE 'CREATE INDEX IDX_EVENTS_USER     ON DBGUARD_EVENTS(DB_USER)';
     EXCEPTION WHEN OTHERS THEN IF SQLCODE = -955 THEN NULL; ELSE RAISE; END IF; END;`,

    `BEGIN EXECUTE IMMEDIATE 'CREATE INDEX IDX_EVENTS_TABLE    ON DBGUARD_EVENTS(TABLE_NAME)';
     EXCEPTION WHEN OTHERS THEN IF SQLCODE = -955 THEN NULL; ELSE RAISE; END IF; END;`,

    `BEGIN EXECUTE IMMEDIATE 'CREATE INDEX IDX_EVENTS_CATEGORY ON DBGUARD_EVENTS(EVENT_CATEGORY)';
     EXCEPTION WHEN OTHERS THEN IF SQLCODE = -955 THEN NULL; ELSE RAISE; END IF; END;`,

    `BEGIN EXECUTE IMMEDIATE 'CREATE INDEX IDX_EVENTS_SCHEMA   ON DBGUARD_EVENTS(SCHEMA_NAME)';
     EXCEPTION WHEN OTHERS THEN IF SQLCODE = -955 THEN NULL; ELSE RAISE; END IF; END;`,

    `BEGIN EXECUTE IMMEDIATE 'CREATE INDEX IDX_EVENTS_STATUS   ON DBGUARD_EVENTS(EVENT_STATUS)';
     EXCEPTION WHEN OTHERS THEN IF SQLCODE = -955 THEN NULL; ELSE RAISE; END IF; END;`,

    `BEGIN EXECUTE IMMEDIATE 'CREATE INDEX IDX_EVENTS_SESSION  ON DBGUARD_EVENTS(SESSION_ID)';
     EXCEPTION WHEN OTHERS THEN IF SQLCODE = -955 THEN NULL; ELSE RAISE; END IF; END;`,

    `BEGIN EXECUTE IMMEDIATE 'CREATE INDEX IDX_EVENTS_COLLECTD ON DBGUARD_EVENTS(COLLECTED_AT DESC)';
     EXCEPTION WHEN OTHERS THEN IF SQLCODE = -955 THEN NULL; ELSE RAISE; END IF; END;`,

    // ── DBGUARD_SESSIONS ──────────────────────────────────────────────────────
    // Tracks per-session context. Updated as events arrive within a session.
    // Enables session-level analytics: "this session touched 12 tables, ran 400 SELECTs"
    `BEGIN
        EXECUTE IMMEDIATE '
            CREATE TABLE DBGUARD_SESSIONS (
                SESSION_ID          VARCHAR2(100)   PRIMARY KEY,
                DB_USER             VARCHAR2(100),
                CLIENT_HOST         VARCHAR2(200),
                CLIENT_PROGRAM      VARCHAR2(200),
                OS_USER             VARCHAR2(100),
                AUTH_TYPE           VARCHAR2(200),
                LOGON_TIME          TIMESTAMP,
                LOGOFF_TIME         TIMESTAMP,
                TOTAL_EVENTS        NUMBER  DEFAULT 0,
                TOTAL_DML           NUMBER  DEFAULT 0,
                TOTAL_DDL           NUMBER  DEFAULT 0,
                TOTAL_SELECTS       NUMBER  DEFAULT 0,
                TOTAL_FAILURES      NUMBER  DEFAULT 0,
                TOTAL_PRIVILEGE_OPS NUMBER  DEFAULT 0,
                SESSION_RISK        NUMBER(3) DEFAULT 0,
                IS_SUSPICIOUS       NUMBER(1) DEFAULT 0,
                LAST_SEEN           TIMESTAMP
            )
        ';
    EXCEPTION
        WHEN OTHERS THEN
            IF SQLCODE = -955 THEN NULL; ELSE RAISE; END IF;
    END;`,

    `BEGIN EXECUTE IMMEDIATE 'CREATE INDEX IDX_SESSIONS_USER ON DBGUARD_SESSIONS(DB_USER)';
     EXCEPTION WHEN OTHERS THEN IF SQLCODE = -955 THEN NULL; ELSE RAISE; END IF; END;`,

    `BEGIN EXECUTE IMMEDIATE 'CREATE INDEX IDX_SESSIONS_HOST ON DBGUARD_SESSIONS(CLIENT_HOST)';
     EXCEPTION WHEN OTHERS THEN IF SQLCODE = -955 THEN NULL; ELSE RAISE; END IF; END;`,

    // ── DBGUARD_ALERTS ────────────────────────────────────────────────────────
    `BEGIN
        EXECUTE IMMEDIATE '
            CREATE TABLE DBGUARD_ALERTS (
                ALERT_ID            VARCHAR2(36)    PRIMARY KEY,
                EVENT_ID            VARCHAR2(36)    REFERENCES DBGUARD_EVENTS(EVENT_ID),
                SEVERITY            VARCHAR2(10),
                SEVERITY_SCORE      NUMBER(3),
                RULE_TRIGGERED      VARCHAR2(200),
                AI_NARRATIVE        CLOB,
                ALERT_TIME          TIMESTAMP       DEFAULT SYSTIMESTAMP,
                IS_ACKNOWLEDGED     NUMBER(1)       DEFAULT 0,
                ACKNOWLEDGED_BY     VARCHAR2(100),
                ACKNOWLEDGED_AT     TIMESTAMP
            )
        ';
    EXCEPTION
        WHEN OTHERS THEN
            IF SQLCODE = -955 THEN NULL; ELSE RAISE; END IF;
    END;`,

    `BEGIN EXECUTE IMMEDIATE 'CREATE INDEX IDX_ALERTS_EVENT    ON DBGUARD_ALERTS(EVENT_ID)';
     EXCEPTION WHEN OTHERS THEN IF SQLCODE = -955 THEN NULL; ELSE RAISE; END IF; END;`,

    `BEGIN EXECUTE IMMEDIATE 'CREATE INDEX IDX_ALERTS_SEVERITY ON DBGUARD_ALERTS(SEVERITY)';
     EXCEPTION WHEN OTHERS THEN IF SQLCODE = -955 THEN NULL; ELSE RAISE; END IF; END;`,

    `BEGIN EXECUTE IMMEDIATE 'CREATE INDEX IDX_ALERTS_TIME     ON DBGUARD_ALERTS(ALERT_TIME DESC)';
     EXCEPTION WHEN OTHERS THEN IF SQLCODE = -955 THEN NULL; ELSE RAISE; END IF; END;`,

    `BEGIN EXECUTE IMMEDIATE 'CREATE INDEX IDX_ALERTS_ACK      ON DBGUARD_ALERTS(IS_ACKNOWLEDGED)';
     EXCEPTION WHEN OTHERS THEN IF SQLCODE = -955 THEN NULL; ELSE RAISE; END IF; END;`,

    // ── DBGUARD_RULE_HITS ─────────────────────────────────────────────────────
    `BEGIN
        EXECUTE IMMEDIATE '
            CREATE TABLE DBGUARD_RULE_HITS (
                HIT_ID          VARCHAR2(36)    PRIMARY KEY,
                EVENT_ID        VARCHAR2(36)    REFERENCES DBGUARD_EVENTS(EVENT_ID),
                RULE_NAME       VARCHAR2(200),
                RULE_CATEGORY   VARCHAR2(50),
                SEVERITY        VARCHAR2(10),
                MATCHED_AT      TIMESTAMP       DEFAULT SYSTIMESTAMP,
                PASSED_TO_AI    NUMBER(1)       DEFAULT 0
            )
        ';
    EXCEPTION
        WHEN OTHERS THEN
            IF SQLCODE = -955 THEN NULL; ELSE RAISE; END IF;
    END;`,

    `BEGIN EXECUTE IMMEDIATE 'CREATE INDEX IDX_RULEHITS_EVENT ON DBGUARD_RULE_HITS(EVENT_ID)';
     EXCEPTION WHEN OTHERS THEN IF SQLCODE = -955 THEN NULL; ELSE RAISE; END IF; END;`,

    // ── DBGUARD_SENSITIVE_OBJECTS ─────────────────────────────────────────────
    // Admin-managed registry of sensitive tables/views.
    // Populated by: (1) manual admin input, (2) auto-detection heuristic.
    // IS_ACTIVE flag lets admins disable without deleting records.
    `BEGIN
        EXECUTE IMMEDIATE '
            CREATE TABLE DBGUARD_SENSITIVE_OBJECTS (
                ID                  VARCHAR2(36)    PRIMARY KEY,
                SCHEMA_NAME         VARCHAR2(100)   NOT NULL,
                OBJECT_NAME         VARCHAR2(200)   NOT NULL,
                SENSITIVITY         VARCHAR2(20)    NOT NULL,
                REASON              VARCHAR2(1000),
                SENSITIVE_COLUMNS   VARCHAR2(2000),
                DETECTION_METHOD    VARCHAR2(20)    DEFAULT ''MANUAL'',
                ADDED_BY            VARCHAR2(100),
                ADDED_AT            TIMESTAMP       DEFAULT SYSTIMESTAMP,
                IS_ACTIVE           NUMBER(1)       DEFAULT 1,
                CONSTRAINT UQ_SENSITIVE_OBJ UNIQUE (SCHEMA_NAME, OBJECT_NAME)
            )
        ';
    EXCEPTION
        WHEN OTHERS THEN
            IF SQLCODE = -955 THEN NULL; ELSE RAISE; END IF;
    END;`,

    `BEGIN EXECUTE IMMEDIATE 'CREATE INDEX IDX_SENSITIVE_SCHEMA ON DBGUARD_SENSITIVE_OBJECTS(SCHEMA_NAME)';
     EXCEPTION WHEN OTHERS THEN IF SQLCODE = -955 THEN NULL; ELSE RAISE; END IF; END;`,

    // Also add SENSITIVITY_LEVEL and SENSITIVITY_REASON to DBGUARD_EVENTS
    // These are set per-event based on registry lookup
    `BEGIN
        EXECUTE IMMEDIATE 'ALTER TABLE DBGUARD_EVENTS ADD SENSITIVITY_LEVEL VARCHAR2(20)';
    EXCEPTION
        WHEN OTHERS THEN
            IF SQLCODE = -1430 THEN NULL; ELSE RAISE; END IF;
    END;`,

    `BEGIN
        EXECUTE IMMEDIATE 'ALTER TABLE DBGUARD_EVENTS ADD SENSITIVITY_REASON VARCHAR2(500)';
    EXCEPTION
        WHEN OTHERS THEN
            IF SQLCODE = -1430 THEN NULL; ELSE RAISE; END IF;
    END;`,

    // ── DBGUARD_REPORTS ───────────────────────────────────────────────────────
    `BEGIN
        EXECUTE IMMEDIATE '
            CREATE TABLE DBGUARD_REPORTS (
                REPORT_ID       VARCHAR2(36)    PRIMARY KEY,
                REPORT_TYPE     VARCHAR2(50),
                REPORT_DATE     DATE,
                TOTAL_EVENTS    NUMBER,
                SUCCESS_COUNT   NUMBER,
                FAILURE_COUNT   NUMBER,
                TOP_USER        VARCHAR2(100),
                TOP_TABLE       VARCHAR2(100),
                CRITICAL_COUNT  NUMBER,
                HIGH_COUNT      NUMBER,
                MEDIUM_COUNT    NUMBER,
                LOW_COUNT       NUMBER,
                DML_COUNT       NUMBER,
                DDL_COUNT       NUMBER,
                SESSION_COUNT   NUMBER,
                PRIVILEGE_COUNT NUMBER,
                SELECT_COUNT    NUMBER,
                SENSITIVE_COUNT NUMBER,
                GENERATED_AT    TIMESTAMP       DEFAULT SYSTIMESTAMP
            )
        ';
    EXCEPTION
        WHEN OTHERS THEN
            IF SQLCODE = -955 THEN NULL; ELSE RAISE; END IF;
    END;`,

    // DBGUARD_NETWORK
    `BEGIN
        EXECUTE IMMEDIATE '
            CREATE TABLE DBGUARD_IP_SESSIONS (
                ID              VARCHAR2(36)    PRIMARY KEY,
                SESSION_SID     NUMBER,
                SESSION_SERIAL  NUMBER,
                DB_USER         VARCHAR2(100),
                CLIENT_IP       VARCHAR2(50),
                CLIENT_HOST     VARCHAR2(200),
                CLIENT_PROGRAM  VARCHAR2(200),
                OS_USER         VARCHAR2(100),
                LOGON_TIME      TIMESTAMP,
                LOGOFF_TIME     TIMESTAMP,
                SESSION_STATUS  VARCHAR2(20)    DEFAULT ''ACTIVE'',
                COLLECTED_AT    TIMESTAMP       DEFAULT SYSTIMESTAMP
            )
        ';
    EXCEPTION
        WHEN OTHERS THEN
            IF SQLCODE = -955 THEN NULL; ELSE RAISE; END IF;
    END;`,

    `BEGIN EXECUTE IMMEDIATE 'CREATE INDEX IDX_IPSESS_USER   ON DBGUARD_IP_SESSIONS(DB_USER)';
    EXCEPTION WHEN OTHERS THEN IF SQLCODE = -955 THEN NULL; ELSE RAISE; END IF; END;`,

    `BEGIN EXECUTE IMMEDIATE 'CREATE INDEX IDX_IPSESS_IP     ON DBGUARD_IP_SESSIONS(CLIENT_IP)';
    EXCEPTION WHEN OTHERS THEN IF SQLCODE = -955 THEN NULL; ELSE RAISE; END IF; END;`,

    `BEGIN EXECUTE IMMEDIATE 'CREATE INDEX IDX_IPSESS_TIME   ON DBGUARD_IP_SESSIONS(LOGON_TIME DESC)';
    EXCEPTION WHEN OTHERS THEN IF SQLCODE = -955 THEN NULL; ELSE RAISE; END IF; END;`,

    `BEGIN
        EXECUTE IMMEDIATE '
            CREATE TABLE DBGUARD_FIREWALL_RULES (
                RULE_ID         VARCHAR2(36)    PRIMARY KEY,
                IP_ADDRESS      VARCHAR2(50)    NOT NULL,
                ACTION          VARCHAR2(10)    NOT NULL,
                REASON          VARCHAR2(500),
                EXECUTED_BY     VARCHAR2(100),
                EXECUTED_AT     TIMESTAMP       DEFAULT SYSTIMESTAMP,
                OS_RESULT       VARCHAR2(1000),
                IS_ACTIVE       NUMBER(1)       DEFAULT 1
            )
        ';
    EXCEPTION
        WHEN OTHERS THEN
            IF SQLCODE = -955 THEN NULL; ELSE RAISE; END IF;
    END;`,

    `BEGIN EXECUTE IMMEDIATE 'CREATE INDEX IDX_FW_IP ON DBGUARD_FIREWALL_RULES(IP_ADDRESS)';
    EXCEPTION WHEN OTHERS THEN IF SQLCODE = -955 THEN NULL; ELSE RAISE; END IF; END;`


];

// ─── POOL INIT ────────────────────────────────────────────────────────────────

async function initDB() {
    try {
        pool = await oracledb.createPool({
            user: process.env.ADB_USER,
            password: process.env.ADB_PASSWORD,
            connectString: process.env.ADB_SERVICE_NAME,
            configDir: process.env.ADB_WALLET_LOCATION,
            walletLocation: process.env.ADB_WALLET_LOCATION,
            walletPassword: process.env.ADB_WALLET_PASSWORD,
            poolMin: 2,
            poolMax: 20,
            poolIncrement: 2,
            queueTimeout: 30000,
            poolTimeout: 60
        });

        console.log('[DB] Connection pool created.');

        // Run all schema DDL — idempotent, safe to run on every startup
        const conn = await pool.getConnection();
        try {
            for (const sql of SCHEMA_DDL) {
                await conn.execute(sql);
            }
            await conn.commit();
            console.log('[DB] Schema verified/created successfully.');
        } finally {
            await conn.close();
        }

    } catch (err) {
        console.error('[DB] Initialization error:', err.message);
        throw err;
    }
}

async function getConnection() {
    if (!pool) throw new Error('DB pool not initialized.');
    return await pool.getConnection();
}

async function closePool() {
    if (pool) {
        await pool.close(10);
        console.log('[DB] Pool closed.');
    }
}

module.exports = { initDB, getConnection, closePool };