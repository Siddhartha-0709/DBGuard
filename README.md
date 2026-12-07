# DBGuard — AI-Enabled Oracle Database Activity Monitoring & Security Platform

**DBGuard** (also branded **DBGuard AI** in the web console) is an Oracle Database Activity Monitoring (DAM) and security platform inspired by **Oracle Audit Vault and Database Firewall (AVDF)** with built-in OS-level network firewall enforcement and OCI Generative AI alert triage.

It continuously monitors **Oracle Database 19c** (`ORCLCDB` / `ORCLPDB1`) via **Oracle Unified Auditing**, reconstructs before-and-after DML row states via **Oracle LogMiner** (with OCI Object Storage archive-log fallback), detects privilege escalations, brute-force attempts, sensitive data access, and after-hours activity, stores normalized telemetry in **Oracle Autonomous Database (ATP)**, and enables administrators to block malicious source IPs directly on the database host using **`firewalld` / `iptables`**.

---

## Table of Contents

1. [Tech Stack](#tech-stack)
2. [System Architecture](#system-architecture)
3. [Repository Structure](#repository-structure)
4. [Internal Engineering & Data Capture Pipeline](#internal-engineering--data-capture-pipeline)
   - [1. Unified Audit Trail Polling (`dbguard-collector`)](#1-unified-audit-trail-polling-dbguard-collector)
   - [2. LogMiner Before/After Reconstruction & OCI Fallback](#2-logminer-beforeafter-reconstruction--oci-fallback)
   - [3. Local Buffering & Fault Tolerance](#3-local-buffering--fault-tolerance)
   - [4. Source IP Capture Trigger & Session Correlation](#4-source-ip-capture-trigger--session-correlation)
   - [5. Processor Ingestion, Column Diff Parsing & Repeat Tagging](#5-processor-ingestion-column-diff-parsing--repeat-tagging)
   - [6. Three-Layer Sensitive Data Discovery & Automated FGA](#6-three-layer-sensitive-data-discovery--automated-fga)
   - [7. Security Rule Engine & Session Risk Scoring](#7-security-rule-engine--session-risk-scoring)
   - [8. OCI Generative AI Alert Analysis](#8-oci-generative-ai-alert-analysis)
   - [9. OS-Level Firewall Enforcement (`firewalld` / `iptables`)](#9-os-level-firewall-enforcement-firewalld--iptables)
5. [Database Schemas](#database-schemas)
6. [REST API Reference](#rest-api-reference)
7. [Web Console (`dbguard-frontend`)](#web-console-dbguard-frontend)
8. [Setup & Configuration](#setup--configuration)

---

## Tech Stack

| Layer | Technologies |
| :--- | :--- |
| **Monitored Database** | Oracle Database 19c (`ORCLCDB` / `ORCLPDB1`), Unified Auditing (`UNIFIED_AUDIT_TRAIL`), Fine-Grained Auditing (`DBMS_FGA`), LogMiner (`DBMS_LOGMNR`), `AFTER LOGON` PL/SQL Trigger |
| **Collector Service** | Node.js (CommonJS), `oracledb` (`^6.10.0`), `axios`, `dotenv`, OCI CLI (`oci os object get`) |
| **Processor & API Service** | Node.js, Express 5 (`^5.2.1`), `oracledb` connection pool + Oracle Wallet (`Wallet19c`), OCI Generative AI REST API |
| **Repository Store** | Oracle Autonomous Database (ATP) via mTLS Wallet |
| **OS Firewall Enforcement** | Linux `firewalld` (`firewall-cmd`) with automatic fallback to `iptables` on TCP port `1521` |
| **Frontend Console** | React 19, Vite 8, Tailwind CSS 3, React Router 7, Recharts, Lucide Icons, `jspdf` / `jspdf-autotable`, `xlsx` |
| **Process Management** | PM2 (`pm2 start`) + `serve` |

---

## System Architecture

```text
+-------------------------------------------------------------------------+
|                    SOURCE: Oracle Database 19c Host                     |
|                                                                         |
|  +-----------------------+    +------------------+    +--------------+  |
|  | UNIFIED_AUDIT_TRAIL   |    | Redo / Archive   |    | AFTER LOGON  |  |
|  | (PDB: ORCLPDB1)       |    | Logs + OCI Bucket|    | Trigger      |  |
|  +-----------+-----------+    +--------+---------+    +------+-------+  |
|              |                         |                     |          |
|              |                         |        DBGUARD_SESSION_IPS     |
|              v                         v                     v          |
|  +-------------------------------------------------------------------+  |
|  |                   dbguard-collector (Node.js)                     |  |
|  |  - audit_fetcher.js  (Timestamp watermark +1ms, noise filtering)  |  |
|  |  - collector.js      (CDB LogMiner UNDO + OCI Object Storage)     |  |
|  |  - ip_fetcher.js     (Polls staging table + V$SESSION status)     |  |
|  |  - index.js          (isPolling lock + event_buffer.jsonl replay) |  |
|  +-----------------+-------------------------------+-----------------+  |
+--------------------|-------------------------------|--------------------+
                     | POST /ingest                  | POST /dashboard/
                     | (batched, sanitized events)   |      ingest-ip-sessions
                     v                               v
+-------------------------------------------------------------------------+
|                   dbguard-processor (Express.js :4000)                  |
|                                                                         |
|  +------------------+  +---------------------+  +--------------------+  |
|  | aggregator.js    |->| sensitivity.js      |->| processor.js       |  |
|  | 3s repeat window |  | Static + Heuristic  |  | Column diff parser |  |
|  | (never drops)    |  | + DBMS_FGA installer|  | + Session scoring  |  |
|  +------------------+  +---------------------+  +---------+----------+  |
|                                                           |             |
|  +------------------+  +---------------------+            v             |
|  | OS Firewall      |  | OCI GenAI (ai.js)   |<-- rules.js (33 rules)   |
|  | firewalld /      |  | CRITICAL & HIGH     |    After-hours, Escalation|
|  | iptables :1521   |  | narrative + action  |    Brute-force, High-val |
|  +--------+---------+  +----------+----------+            |             |
|           |                       |                       |             |
+-----------|-----------------------|-----------------------|-------------+
            |                       v                       v
            |            +-------------------------------------+
            |            | Oracle Autonomous Database (ATP)    |
            |            | DBGUARD_EVENTS, DBGUARD_ALERTS,     |
            |            | DBGUARD_SESSIONS, DBGUARD_RULE_HITS,|
            |            | DBGUARD_SENSITIVE_OBJECTS,          |
            |            | DBGUARD_REPORTS, DBGUARD_IP_SESSIONS|
            |            | DBGUARD_FIREWALL_RULES              |
            |            +------------------+------------------+
            |                               ^
            |                               | HTTPS / REST (API Gateway)
            |            +------------------+------------------+
            +----------->|     dbguard-frontend (React/Vite)   |
                         |  Dashboard, Events, Alerts,         |
                         |  Sessions, IP Sessions & Firewall,  |
                         |  Reports v2 (PDF/XLSX), Sensitive   |
                         +-------------------------------------+
```

---

## Repository Structure

```text
DBGuard/
├── dbguard-collector/              # Source-side polling & LogMiner enrichment daemon
│   ├── index.js                    # Poll loop, concurrency lock, JSONL buffer, HTTP shipper
│   ├── audit_fetcher.js            # UNIFIED_AUDIT_TRAIL poller, event classifier, bookmarking
│   ├── collector.js                # CDB LogMiner SQL_UNDO enrichment + OCI Object Storage fallback
│   ├── ip_fetcher.js               # Polls DBGUARD_SESSION_IPS + cross-references V$SESSION
│   ├── adump_reader.js             # Legacy .aud file parser (superseded by Unified Auditing)
│   ├── networking-enablement.sql   # Source DDL: DBGUARD_SESSION_IPS table + DBGUARD_CAPTURE_IP trigger
│   ├── CDBADMIN.sql                # CDB diagnostic queries (SCN, V$ARCHIVED_LOG, V$LOGMNR_CONTENTS)
│   ├── start_server.sh             # PM2 startup script ("DB_Guard Collector")
│   └── package.json
│
├── dbguard-processor/              # Central ingestion, analytics, AI, firewall & REST API server
│   ├── index.js                    # Express app (:4000), chunked parallel /ingest pipeline
│   ├── db.js                       # Oracle ATP connection pool (Wallet) & idempotent schema DDL
│   ├── processor.js                # Event persistence, column-change diff parser, session scoring
│   ├── aggregator.js               # 3s sliding window repeat-tagger (zero-drop audit policy)
│   ├── sensitivity.js              # 3-layer sensitive data registry, column heuristics & DBMS_FGA
│   ├── rules.js                    # Security rule engine (CRITICAL / HIGH / MEDIUM / LOW)
│   ├── ai.js                       # OCI Generative AI client for CRITICAL/HIGH alert narratives
│   ├── reporter.js                 # Midnight & on-demand daily summary report generator
│   ├── routes.js                   # Dashboard, alerts, sessions, sensitive objects, IP & firewall APIs
│   ├── routesv2.js                 # Detailed Reports v2 APIs (/dml, /ddl, /logins, /user-activity, etc.)
│   ├── Wallet19c/                  # Oracle Autonomous Database client wallet artifacts
│   ├── start_server.sh             # PM2 startup script ("DB_Guard Processor Main")
│   └── package.json
│
└── dbguard-frontend/               # React + Vite + Tailwind web security console
    ├── src/
    │   ├── App.jsx                 # Client-side routes
    │   ├── api/client.js           # Axios client configured for API Gateway / Processor
    │   ├── context/ThemeContext.jsx
    │   ├── utils/fmt.js            # IST / UTC timestamp formatting helpers
    │   ├── components/layout/      # Layout, Sidebar, Topbar
    │   └── pages/
    │       ├── Dashboard.jsx       # KPIs, daily activity bar chart, recent alerts
    │       ├── Events.jsx          # Filterable event log, SQL Redo/Undo, Column Changes diff, PDF
    │       ├── Alerts.jsx          # Alert cards, severity score bars, AI narratives, Ack modal
    │       ├── Sessions.jsx        # Session risk scores, per-session operation counters
    │       ├── IPSessions.jsx      # Live IP sessions + Block/Unblock iptables modal + rule history
    │       ├── Sensitive.jsx       # Sensitive object registry + sensitive event audit log
    │       ├── Reports.jsx         # 7-tab Reports v2 suite with Recharts + PDF/Excel export
    │       ├── ReportHistory.jsx   # Daily report snapshots + on-demand generation modal
    │       └── TopActivity.jsx     # Top Users & Top Tables analytics + PDF export
    ├── start_server.sh             # PM2 serve script for built dist/ on port 5173
    └── package.json
```

---

## Internal Engineering & Data Capture Pipeline

### 1. Unified Audit Trail Polling (`dbguard-collector`)

Implemented in `dbguard-collector/audit_fetcher.js`:

- **Direct PDB Connection**: Connects to the monitored PDB (`DB_CONNECT_STRING`) as `DB_AUDIT_USER` with `oracledb.fetchAsString = [oracledb.CLOB]` so `SQL_TEXT` and `SQL_BINDS` serialize cleanly.
- **High-Precision Watermark Bookmarking**:
  - Reads the last processed timestamp from `POLL_TIME_FILE` (default `/opt/dbguard/last_poll_time.json`, falling back to `now - 60s` on first boot).
  - Queries `UNIFIED_AUDIT_TRAIL` for `EVENT_TIMESTAMP > :lastPollTime AND EVENT_TIMESTAMP <= :now` ordered ascending, capped at `FETCH FIRST 500 ROWS ONLY` per cycle.
  - Because JavaScript `Date` truncates Oracle's microsecond precision to milliseconds, the collector advances the bookmark by `lastEventTime.getTime() + 1` ms (`maxPollTime`) **only after** the processor acknowledges receipt with HTTP `200`. This prevents re-fetching the boundary row while guaranteeing no silent data loss if the processor is down.
- **SQL-Level Noise Filtering**:
  - Excludes internal monitoring and Oracle system accounts (`DBGUARD_AUDIT`, `C##DBGUARD`, `DB_GUARD`, `AUDSYS`, `ORACLE_OCM`, `DV_OWNER`, `DVSYS`, `GSMADMIN_INTERNAL`, `GSMCATUSER`, `GSMUSER`, `APPQOSSYS`, `C##PROMETHEUS`).
  - Excludes internal dictionary objects (`USER$`, `OBJ$`, `X$%`, `GV$%`, `V$%`, `V_$%`, `SYS_%`, `ISEQ$$_%`, `METAXSL%`, `DBGUARD_SESSION_IPS`, etc.) and routine `SYS`/`SYSTEM` `SELECT`/`EXECUTE`/`ALTER SESSION`/`COMMIT` operations.
  - Filters `ACTION_NAME` to 40+ security-relevant actions spanning DML, `SELECT` (FGA), `LOGON`/`LOGOFF`, DDL, Privilege management, and System commands.
- **Canonical Classification (`classifyEvent`)**:
  - Maps each UAT row into one of 8 categories: `AUTH_FAILURE` (`LOGON` with `RETURN_CODE !== 0`), `SESSION` (`LOGON`/`LOGOFF`), `DML`, `DATA_ACCESS` (`SELECT` or populated `FGA_POLICY_NAME`), `DDL`, `PRIVILEGE`, `SYSTEM`, or `OTHER`.

---

### 2. LogMiner Before/After Reconstruction & OCI Fallback

Implemented in `dbguard-collector/collector.js` and invoked by `enrichWithUndo()` in `dbguard-collector/index.js`:

Oracle's `UNIFIED_AUDIT_TRAIL` records the executed SQL (`SQL_TEXT`) and SCN for `UPDATE` and `DELETE` statements, but does not store the pre-modification row values (before-image). DBGuard bridges this gap using **Oracle LogMiner**:

1. **Candidate Filtering & SCN Window**:
   - Inspects fresh events from `audit_fetcher.js` for `operation IN ('UPDATE', 'DELETE')` that carry an `scn`.
   - Connects to the **CDB root** (`DB_CONNECT_STRING_CDB`), which is required by `DBMS_LOGMNR`, queries `SELECT CURRENT_SCN FROM V$DATABASE`, and computes a widened scan window `[minSCN - 500, min(maxSCN + 500, currentSCN)]`.
2. **Archive & Online Redo Log Resolution**:
   - Queries `V$ARCHIVED_LOG` (`NEXT_CHANGE# >= :startScn AND FIRST_CHANGE# <= :endScn AND STANDBY_DEST = 'NO' AND STATUS = 'A'`) for archived redo logs covering the SCN span. (Oracle retains catalog metadata in `V$ARCHIVED_LOG` even after physical `.arc` files are moved off local disk.)
   - Queries `V$LOG` joined with `V$LOGFILE` (`STATUS = 'CURRENT'`) and injects the active online redo log if `endSCN` extends past the latest archived log (or when no archived logs exist yet).
3. **OCI Object Storage Archive Fallback**:
   - For each required archive log, checks `fs.existsSync(localPath)`.
   - If the file has been purged from local storage, `deriveObjectKey()` strips `BASE_ARCHIVE_PATH` (e.g. `/u01/app/oracle/archivelog/ORCLCDB/archivelog/2026_06_17/o1_mf_1_175_.arc` → `2026_06_17/o1_mf_1_175_.arc`) and executes `oci os object get` to download it into `TMP_DOWNLOAD_DIR` (`/tmp/dbguard_archlogs`).
   - Downloaded files are tracked and **always deleted** in a `finally` block immediately after the batch finishes.
4. **Date-Batched Mining & FIFO Matching**:
   - `groupLogsByDate()` groups log files by their `YYYY_MM_DD` parent directory and processes one day-batch per LogMiner session so memory remains bounded even during multi-day catch-ups.
   - Calls `DBMS_LOGMNR.ADD_LOGFILE` (`NEW` for the first file, `ADDFILE` for subsequent files) and starts mining with:
     - `DBMS_LOGMNR.DICT_FROM_ONLINE_CATALOG`
     - `DBMS_LOGMNR.NO_ROWID_IN_STMT`
     - `DBMS_LOGMNR.COMMITTED_DATA_ONLY`
   - Queries `V$LOGMNR_CONTENTS` for `OPERATION IN ('UPDATE', 'DELETE') AND SQL_UNDO IS NOT NULL`, excluding internal schemas and audit tables.
   - Stores results in a `Map` keyed by `SEG_OWNER|TABLE_NAME|SCN` → `Array<sql_undo>` and attaches them to matching audit events in FIFO order (`undoList.shift()`) to preserve statement ordering when multiple changes share the same SCN.

---

### 3. Local Buffering & Fault Tolerance

Implemented in `dbguard-collector/index.js`:

- **Concurrency Guard (`isPolling`)**: Prevents overlapping `setInterval` ticks if a LogMiner run or processor HTTP call takes longer than `POLL_INTERVAL` (default `10s`).
- **Disk Replay Buffer (`event_buffer.jsonl`)**:
  - If `POST /ingest` fails or times out (`300s`), fresh sanitized events are appended to `BUFFER_FILE` (`/opt/dbguard/event_buffer.jsonl`) and the UAT poll timestamp is **not** advanced.
  - On the next cycle, buffered events are read and prepended to any fresh events. The buffer file is deleted and `last_poll_time.json` is advanced only after a confirmed `200` response.
- **Graceful Degradation**: LogMiner UNDO enrichment is best-effort; if it fails or a log file is unavailable, the audit event still flows through with `sql_undo: null` and logs a warning in `sanitizeEvents()`.

---

### 4. Source IP Capture Trigger & Session Correlation

Implemented in `dbguard-collector/networking-enablement.sql` and `dbguard-collector/ip_fetcher.js`:

- **Why a Logon Trigger?** Oracle's `UNIFIED_AUDIT_TRAIL` records `USERHOST` (hostname) but does not reliably populate a dedicated client IP column across all connection modes.
- **Database Trigger (`DBGUARD_CAPTURE_IP`)**:
  - An `AFTER LOGON ON DATABASE` trigger reads `SYS_CONTEXT('USERENV', 'IP_ADDRESS')`, `HOST`, `MODULE`, and `OS_USER`, resolves `SID` and `SERIAL#` from `V$SESSION` (`AUDSID = SYS_CONTEXT('USERENV','SESSIONID')`), and writes to the staging table `DBGUARD_SESSION_IPS` (`IS_COLLECTED = 0`).
  - Excludes internal accounts (`SYS`, `SYSTEM`, `AUDSYS`, `DBSNMP`, `OUTLN`, `APPQOSSYS`, `DBGUARD_AUDIT`, `C##DBGUARD`) and wraps execution in `EXCEPTION WHEN OTHERS THEN NULL` so monitoring errors can never block legitimate logins.
- **IP Fetcher (`ip_fetcher.js`)**:
  - Runs on every poll cycle, fetching up to 100 rows where `IS_COLLECTED = 0`.
  - Cross-references live `V$SESSION` (`TYPE = 'USER'`) by `SID` and `SERIAL#` to label each session's live status (or `DISCONNECTED` if already closed).
  - Ships the records to `POST /dashboard/ingest-ip-sessions` (stored in `DBGUARD_IP_SESSIONS` on ATP) and updates `IS_COLLECTED = 1, COLLECTED_AT = SYSTIMESTAMP` on the source staging table.

---

### 5. Processor Ingestion, Column Diff Parsing & Repeat Tagging

Implemented in `dbguard-processor/index.js`, `aggregator.js`, and `processor.js`:

- **Wave-Based Parallel Ingestion (`dbguard-processor/index.js`)**:
  - Accepts payloads up to `200mb` at `POST /ingest`, splits events into chunks of `50` (`CHUNK_SIZE`), and runs waves of up to `4` parallel chunks (`MAX_PARALLEL`) against an ATP connection pool (`poolMin: 2`, `poolMax: 20`).
  - **Catch-up Mode**: Batches exceeding `CATCHUP_THRESHOLD = 100` events automatically disable live OCI GenAI calls (`isCatchup = true`) to prevent API rate-limit bottlenecks while still persisting all events and rule-fallback alerts.
- **Zero-Drop Repeat Aggregator (`aggregator.js`)**:
  - Maintains a `3000ms` (`WINDOW_MS`) sliding window keyed by actor + action (`db_user|operation|table_name|client_host` for DML/SELECT, distinct `entry_id` keys for `SESSION` and `AUTH_FAILURE`).
  - **Never drops audit rows**: every event is persisted to `DBGUARD_EVENTS`, while repeated events are tagged with `is_repeated: true` and `repeat_count > 1` for brute-force rules and AI throttling.
- **Column-Level Before/After Diff (`parseColumnChanges` in `processor.js`)**:
  - **`UPDATE`**: Extracts `SET col = val` pairs from both `sql_redo` (new values) and LogMiner `sql_undo` (old values) into JSON: `{"changes": [{"column", "old_value", "new_value"}]}`.
  - **`INSERT`**: Tokenizes `INSERT INTO ... (cols) VALUES (vals)` with `old_value: null`.
  - **`DELETE`**: Extracts `WHERE` column predicates as `old_value` with `new_value: null`.
- **Natural-Key Deduplication**: `DBGUARD_EVENTS` enforces `UQ_EVENTS_ENTRY_SESSION (ENTRY_ID, SESSION_ID)`; duplicate deliveries on collector restart/retry trigger `ORA-00001` and are safely skipped.

---

### 6. Three-Layer Sensitive Data Discovery & Automated FGA

Implemented in `dbguard-processor/sensitivity.js`:

1. **Layer 1 — Static Registry (`DBGUARD_SENSITIVE_OBJECTS`)**: Admin-registered tables loaded into an in-memory `Map` at startup and refreshed every 5 minutes (`REGISTRY_REFRESH_MS`).
2. **Layer 2 — Automatic Column-Name Heuristic**:
   - Whenever a previously unseen `SCHEMA.TABLE` appears in a `DML`, `DDL`, or `DATA_ACCESS` event, the processor queries `ALL_TAB_COLUMNS` on the source Oracle 19c DB and matches column names against regex tiers:
     - **CRITICAL**: `SSN`, `SOCIAL_SEC`, `PASSPORT`, `AADHAR`/`AADHAAR`, `NATIONAL_ID`, `GOVT_ID`, `CREDIT_CARD`/`CARD_NUM`/`CVV`/`CVC`, `PAN`, `IBAN`, `SWIFT`, `ROUTING_NUM`, `BANK_ACCOUNT`, `BIOMETRIC`/`FINGERPRINT`/`RETINA`/`FACIAL`.
     - **HIGH**: `SALARY`/`WAGE`/`COMPENSATION`/`BONUS`/`CTC`, `PASSWORD`/`SECRET`/`API_KEY`/`AUTH_TOKEN`/`PRIVATE_KEY`, `DOB`/`BIRTH_DATE`, `EMAIL`, `PHONE`/`MOBILE`, `HOME_ADDRESS`, `MEDICAL`/`DIAGNOSIS`/`PRESCRIPTION`/`PATIENT`.
     - **MEDIUM**: `NAME`/`FIRST_NAME`/`LAST_NAME`, `GENDER`/`SEX`/`RELIGION`/`RACE`/`NATIONALITY`, `INCOME`/`BALANCE`/`AMOUNT`/`NET_WORTH`, `IP_ADDRESS`/`MAC_ADDRESS`, `LATITUDE`/`LONGITUDE`/`GEO_LOCATION`.
   - Matching tables are automatically inserted into `DBGUARD_SENSITIVE_OBJECTS` with `DETECTION_METHOD = 'AUTO_DETECTED'`.
3. **Layer 3 — Automated Oracle FGA Policy Deployment (`installFGAPolicy`)**:
   - Automatically invokes `DBMS_FGA.ADD_POLICY` on the source PDB (`policy_name = DBGUARD_<TABLE>`, `statement_types => 'SELECT'`, `audit_trail => DBMS_FGA.DB + DBMS_FGA.EXTENDED`) covering up to 10 detected sensitive columns (Oracle's FGA column limit).
   - Ensures subsequent `SELECT` queries against sensitive columns are written to `UNIFIED_AUDIT_TRAIL` with `FGA_POLICY_NAME` populated.

---

### 7. Security Rule Engine & Session Risk Scoring

Implemented in `dbguard-processor/rules.js` and `dbguard-processor/processor.js`:

- **Configurable Business Hours**: Configured via `BUSINESS_TZ_OFFSET` (default `5.5` for IST), `BUSINESS_HOUR_START` (default `8` = 08:00), and `BUSINESS_HOUR_END` (default `20` = 20:00).
- **Rule Categories & Key Detections (`rules.js`)**:
  - **CRITICAL**:
    - `SENSITIVE_TABLE_MASS_DELETE` / `SENSITIVE_TABLE_MASS_UPDATE` (on `CRITICAL` tables)
    - `AFTER_HOURS_SENSITIVE_ACCESS` (DML on sensitive tables outside business hours)
    - `AFTER_HOURS_DDL` (any DDL outside business hours)
    - `PRIVILEGE_ESCALATION` (`GRANT` containing `DBA`, `ALL PRIVILEGES`, `SYSDBA`, or `SYSOPER`)
    - `FAILED_LOGIN_BRUTE_FORCE` (`AUTH_FAILURE` with `repeat_count >= 3`)
    - `AUDIT_POLICY_CHANGED` (`AUDIT` / `NOAUDIT`), `ALTER_SYSTEM`, `DB_SHUTDOWN`
    - `SELECT_ON_CRITICAL_TABLE` (FGA `SELECT` on `CRITICAL` tables), `DROP_TABLE_SENSITIVE`
  - **HIGH**:
    - `SUSPICIOUS_HIGH_VALUE_UPDATE` (regex matching `99999+` or 6+ digit numeric assignments in `UPDATE`)
    - `DROP_TABLE`, `ALTER_TABLE`, `TRUNCATE_TABLE`, `DROP_PROCEDURE_OR_TRIGGER`
    - `NEW_USER_CREATED`, `USER_DROPPED`, `PRIVILEGE_GRANT`, `PRIVILEGE_REVOKE`
    - `SENSITIVE_TABLE_INSERT`, `SELECT_ON_HIGH_TABLE`, `FAILED_LOGIN`, `AFTER_HOURS_DML`, `PROXY_USER_DML`, `DB_STARTUP`, `ALTER_DATABASE`
  - **MEDIUM**:
    - `CREATE_TABLE`, `CREATE_PROCEDURE_OR_TRIGGER`, `ALTER_USER`, `DATABASE_LINK_CREATED`
    - `UNKNOWN_PROGRAM_DML` (client program not in known tools: `sqlplus`, `jdbc`, `node`, `python`, `oracle`, `toad`, `sqldeveloper`, `apex`, `forms`, `reports`)
    - `LARGE_TRANSACTION_AMOUNT` (`AMOUNT`/`VALUE`/`TOTAL`/`PRICE` > `100000` on financial tables like `TRANSACTIONS`, `PAYMENTS`, `INVOICES`, `ORDERS`, `LEDGER`, `JOURNAL`, `ACCOUNTS`)
    - `SELECT_ON_MEDIUM_TABLE`, `BULK_DML_REPEATED` (`repeat_count >= 10`)
  - **LOW**:
    - `SUCCESSFUL_LOGIN`, `USER_LOGOFF`, `NON_SENSITIVE_INSERT`, `NON_SENSITIVE_UPDATE`, `NON_SENSITIVE_DELETE`
- **Session Tracking & Risk Scoring (`scoreSession` in `processor.js`)**:
  - Tracks per-session aggregates in `DBGUARD_SESSIONS` (`TOTAL_EVENTS`, `TOTAL_DML`, `TOTAL_DDL`, `TOTAL_SELECTS`, `TOTAL_FAILURES`, `TOTAL_PRIVILEGE_OPS`).
  - Computes `SESSION_RISK` (`0–100`) from failure rate (`>50%`: +25, `>20%`: +10), privilege ops (+10/+20), DDL volume (+10/+20), SELECT volume (+10/+20), sensitive access (+8/+15), after-hours activity (+10), proxy user (+10), and auth failures (+15). Sessions with `SESSION_RISK >= 70` are flagged `IS_SUSPICIOUS = 1`.

---

### 8. OCI Generative AI Alert Analysis

Implemented in `dbguard-processor/ai.js`:

- Any event matching a `CRITICAL` or `HIGH` rule (`shouldSendToAI`) that is neither a repeated throttled event nor part of a catch-up batch (`> 100` events) is sent to **OCI Generative AI** (`OCI_GENAI_ENDPOINT`, `OCI_GENAI_MODEL_ID`) with `temperature: 0`.
- The prompt supplies full operation context, SQL executed (`SQL_REDO`), previous row state (`SQL_UNDO`), client metadata, and all matched rules.
- The model returns a strict JSON payload: `severity`, `severity_score` (0–100), `narrative` (2–3 sentence security assessment), and `recommended_action`, which is persisted in `DBGUARD_ALERTS`.
- If the AI endpoint is unavailable or returns malformed output, the processor falls back gracefully to deterministic rule-engine severity scores (`CRITICAL: 90`, `HIGH: 70`, `MEDIUM: 50`, `LOW: 20`) and narrative.

---

### 9. OS-Level Firewall Enforcement (`firewalld` / `iptables`)

Implemented in `dbguard-processor/routes.js` (`isValidIP`, `execFirewall`, `applyFirewallRule`):

- **Input Validation**: All IP addresses pass strict IPv4/IPv6 regex validation (`isValidIP`) before reaching the shell; invalid inputs return `400`.
- **Duplicate Block Guard**: `POST /dashboard/firewall/block` checks `DBGUARD_FIREWALL_RULES` for an existing active block (`IS_ACTIVE = 1`) and returns `409 Conflict` if already blocked.
- **Linux Enforcement Strategy (`applyFirewallRule`)**:
  - **Primary (`firewalld`)**:
    - Block: `sudo firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="<ip>" port protocol="tcp" port="1521" drop'` followed by `sudo firewall-cmd --reload`.
    - Unblock: `sudo firewall-cmd --permanent --remove-rich-rule=...` followed by `sudo firewall-cmd --reload`.
  - **Fallback (`iptables`)**: If `firewall-cmd` fails (e.g., `firewalld` is inactive or not installed), DBGuard falls back directly to `iptables`:
    - Block: `sudo iptables -I INPUT -s <ip> -p tcp --dport 1521 -j DROP`
    - Unblock: `sudo iptables -D INPUT -s <ip> -p tcp --dport 1521 -j DROP`
- **Audit Trail**: Every block/unblock execution, operator (`EXECUTED_BY`), reason, active status (`IS_ACTIVE`), and exact command + OS output (`OS_RESULT`) is recorded in `DBGUARD_FIREWALL_RULES`.

---

## Database Schemas

### Source Oracle 19c (`ORCLPDB1`)
| Object | Purpose |
| :--- | :--- |
| `UNIFIED_AUDIT_TRAIL` | Built-in Oracle Unified Audit trail view queried by `audit_fetcher.js` |
| `DBGUARD_SESSION_IPS` | Staging table populated by `DBGUARD_CAPTURE_IP` `AFTER LOGON` trigger (`IS_COLLECTED` flag) |

### Target Oracle Autonomous Database (`dbguard-processor/db.js`)
| Table | Purpose |
| :--- | :--- |
| `DBGUARD_EVENTS` | Canonical audit store (`EVENT_ID`, `ENTRY_ID`, `SESSION_ID`, `SCN`, `SQL_REDO`, `SQL_UNDO`, `COLUMN_CHANGES`, `IS_SENSITIVE`, `SENSITIVITY_LEVEL`, `IS_REPEATED`, `REPEAT_COUNT`, etc.) with unique index `UQ_EVENTS_ENTRY_SESSION(ENTRY_ID, SESSION_ID)` |
| `DBGUARD_SESSIONS` | Per-session operation counters, logon/logoff times, `SESSION_RISK` (0–100), and `IS_SUSPICIOUS` flag |
| `DBGUARD_RULE_HITS` | Every matched rule per event (`RULE_NAME`, `RULE_CATEGORY`, `SEVERITY`, `PASSED_TO_AI`) |
| `DBGUARD_ALERTS` | Security alerts with `SEVERITY_SCORE`, `AI_NARRATIVE`, and acknowledgment metadata |
| `DBGUARD_SENSITIVE_OBJECTS` | Registry of `MANUAL` and `AUTO_DETECTED` sensitive tables and columns |
| `DBGUARD_REPORTS` | Daily midnight and on-demand aggregated security snapshots |
| `DBGUARD_IP_SESSIONS` | Collected client IP sessions (`SESSION_SID`, `SESSION_SERIAL`, `CLIENT_IP`, `SESSION_STATUS`) |
| `DBGUARD_FIREWALL_RULES` | Immutable audit log of `BLOCK` / `UNBLOCK` firewall operations and `OS_RESULT` |

---

## REST API Reference

Base server runs on `PORT` (default `4000`).

### Ingestion & Health
| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/health` | Service health check |
| `POST` | `/ingest` | Batch audit event ingestion (`{ events }`, chunked & parallelized) |
| `POST` | `/dashboard/ingest-ip-sessions` | Batch IP session ingestion from `ip_fetcher.js` |

### Monitoring, Alerts & Sensitivity (`/dashboard`)
| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/dashboard/summary` | Total/success/failure event counts, alert severity totals, 5 recent alerts |
| `GET` | `/dashboard/events` | Paginated events with operation, user, table, and status filters |
| `GET` | `/dashboard/events/date` | Paginated events with `date_from` / `date_to` filtering |
| `GET` | `/dashboard/alerts` | Paginated alerts with `severity` and `unack=true` filters |
| `POST` | `/dashboard/alerts/:id/ack` | Acknowledge an alert (`{ acknowledged_by }`) |
| `GET` | `/dashboard/sessions` | Paginated session risk & activity telemetry |
| `GET` | `/dashboard/sessions/suspicious` | Top 50 sessions with `IS_SUSPICIOUS = 1` |
| `GET` | `/dashboard/sensitive-objects` | List registered sensitive tables |
| `POST` | `/dashboard/sensitive-objects` | Manually register a sensitive table (`CRITICAL` / `HIGH` / `MEDIUM`) |
| `DELETE` | `/dashboard/sensitive-objects/:id` | Soft-deactivate a sensitive object (`IS_ACTIVE = 0`) |
| `GET` | `/dashboard/sensitive-events` | Paginated audit events touching sensitive tables |
| `GET` | `/dashboard/top-users` | Top 10 DB users by event volume and failure count |
| `GET` | `/dashboard/top-tables` | Top 10 tables broken down by `INSERT`/`UPDATE`/`DELETE`/`SELECT` |

### IP Sessions & Firewall (`/dashboard`)
| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/dashboard/ip-sessions` | Paginated client IP sessions |
| `POST` | `/dashboard/firewall/block` | Block source IP on TCP `1521` via `firewalld` / `iptables` (`{ ip, reason, executed_by }`) |
| `POST` | `/dashboard/firewall/unblock` | Remove block rule for source IP (`{ ip, reason, executed_by }`) |
| `GET` | `/dashboard/firewall-rules` | Audit history of executed firewall rules |

### Reports & Reports v2
| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/dashboard/reports/activity` | Daily event counts by operation (last 30 days) |
| `GET` | `/dashboard/reports/logins` | Recent `LOGON`/`LOGOFF` events |
| `GET` | `/dashboard/reports/ddl` | Recent DDL events |
| `GET` | `/dashboard/reports/compliance` | Events joined with alert severity & AI narratives |
| `GET` | `/dashboard/reports/history` | List generated daily report snapshots |
| `POST` | `/dashboard/reports/generate` | Trigger daily report snapshot for `{ date }` |
| `GET` | `/dashboard/reports/v2/dml` | Detailed DML report (`INSERT`/`UPDATE`/`DELETE` + `SQL_UNDO` + `COLUMN_CHANGES`) |
| `GET` | `/dashboard/reports/v2/ddl` | Detailed DDL & `GRANT`/`REVOKE` report |
| `GET` | `/dashboard/reports/v2/logins` | Detailed Login/Logoff report with `AUTH_TYPE` and `RETURN_CODE` |
| `GET` | `/dashboard/reports/v2/all-activity` | Unified activity report with summary counters |
| `GET` | `/dashboard/reports/v2/user-activity` | Deep user drill-down (`db_user` required) with operation & table breakdowns |
| `GET` | `/dashboard/reports/v2/users-list` | Distinct DB users for filter autocomplete |
| `GET` | `/dashboard/reports/v2/data-access` | `SELECT` / FGA data access report |
| `GET` | `/dashboard/reports/v2/failed-logins` | Failed authentication report with ORA return-code hotspots & top source IPs |

---

## Web Console (`dbguard-frontend`)

Built with **React 19 + Vite + Tailwind CSS**, auto-refreshing every 30 seconds:

- **Dashboard (`/`)**: Total events, alert severity breakdown, daily DML/SELECT bar chart, and recent alert feed.
- **Events (`/events`)**: Filter by operation, status, DB user, table, and date range; expand rows to view **SQL Redo**, **SQL Undo**, and parsed **Column Changes** (`old_value` vs `new_value`); export to PDF.
- **Alerts (`/alerts`)**: Filter by severity or unacknowledged status; inspect severity score bars, **OCI GenAI** narratives, recommended actions, and acknowledge alerts.
- **Sessions (`/sessions`)**: View per-session risk badges (`NONE`/`LOW`/`MEDIUM`/`HIGH`), operation counters, and session duration.
- **IP Sessions (`/ip-sessions`)**: Inspect unique source IPs, active sessions, and execute **Block IP / Unblock IP** actions directly against the database host firewall with full rule history.
- **Sensitive Objects (`/sensitive`)**: Manage sensitive table registrations (`CRITICAL`/`HIGH`/`MEDIUM`) and review sensitive object access logs.
- **Reports (`/reports`)** & **Report History (`/report-history`)**: 7 detailed audit tabs powered by `/dashboard/reports/v2/*` with charts, Excel (`.xlsx`), and PDF export, plus scheduled/on-demand daily snapshots.
- **Top Activity (`/top-users`, `/top-tables`)**: Ranked activity bar/pie charts and PDF export.

---

## Setup & Configuration

### Prerequisites
- Node.js (v18+ recommended) and PM2 (`npm install -g pm2`)
- Oracle Database 19c (CDB + PDB) with Unified Auditing enabled and Archivelog mode enabled for LogMiner
- Oracle Autonomous Database (ATP) with client wallet (`dbguard-processor/Wallet19c`)
- Optional: OCI CLI configured on the collector host (for archived redo log fallback) and OCI Generative AI credentials
- Linux host with passwordless `sudo` permissions for `firewall-cmd` / `iptables` if using the firewall blocking feature

### 1. Source Database Setup (Oracle 19c)
1. Enable Unified Audit policies on the source DB (`LOGON`/`LOGOFF`, DML, DDL, `GRANT`/`REVOKE`, `ALTER SYSTEM`, `SELECT`).
2. Grant the collector/processor DB users read access to `UNIFIED_AUDIT_TRAIL`, `V$DATABASE`, `V$ARCHIVED_LOG`, `V$LOG`, `V$LOGFILE`, `V$SESSION`, `ALL_TAB_COLUMNS`, and execute privileges on `DBMS_LOGMNR` and `DBMS_FGA`.
3. Run `dbguard-collector/networking-enablement.sql` on the source DB to create `DBGUARD_SESSION_IPS` and the `DBGUARD_CAPTURE_IP` logon trigger.

### 2. Collector Service (`dbguard-collector`)
Configure `dbguard-collector/.env`:

| Variable | Description | Default |
| :--- | :--- | :--- |
| `DB_AUDIT_USER` | Source PDB audit reader username | — |
| `DB_AUDIT_PASSWORD` | Source PDB audit reader password | — |
| `DB_CONNECT_STRING` | Source PDB connect string (e.g., `host:1521/ORCLPDB1`) | — |
| `DB_USER` | Source CDB user for LogMiner (`DBMS_LOGMNR`) | — |
| `DB_PASSWORD` | Source CDB user password | — |
| `DB_CONNECT_STRING_CDB` | Source CDB root connect string | — |
| `PROCESSOR_URL` | Processor ingest endpoint (e.g., `http://localhost:4000/ingest`) | — |
| `POLL_INTERVAL` | Polling interval in seconds | `10` |
| `POLL_TIME_FILE` | Path to UAT timestamp bookmark JSON | `/opt/dbguard/last_poll_time.json` |
| `SCN_FILE` | Path to last LogMiner SCN JSON | `/opt/dbguard/last_scn.json` |
| `BUFFER_FILE` | Path to local JSONL fallback buffer | `/opt/dbguard/event_buffer.jsonl` |
| `BASE_ARCHIVE_PATH` | Local archive log base directory | `/u01/app/oracle/archivelog/ORCLCDB/archivelog` |
| `OCI_BUCKET` | OCI Object Storage bucket for archived redo logs | `DB19cArchiveLogs` |
| `OCI_REGION` | OCI region identifier | `ap-hyderabad-1` |
| `OCI_CLI` | Path to `oci` binary | `/usr/bin/oci` |
| `TMP_DOWNLOAD_DIR` | Temporary directory for downloaded archive logs | `/tmp/dbguard_archlogs` |

Install & start:
```bash
cd dbguard-collector
npm install
./start_server.sh   # or: node index.js
```

### 3. Processor Service (`dbguard-processor`)
Configure `dbguard-processor/.env`:

| Variable | Description | Default |
| :--- | :--- | :--- |
| `PORT` | Express HTTP port | `4000` |
| `ADB_USER` | Oracle Autonomous DB username | — |
| `ADB_PASSWORD` | Oracle Autonomous DB password | — |
| `ADB_SERVICE_NAME` | ATP TNS service name from `tnsnames.ora` | — |
| `ADB_WALLET_LOCATION` | Path to Oracle Wallet directory (e.g., `./Wallet19c`) | — |
| `ADB_WALLET_PASSWORD` | Oracle Wallet password | — |
| `DB_USER` | Source PDB user for `ALL_TAB_COLUMNS` & `DBMS_FGA` | — |
| `DB_PASSWORD` | Source PDB user password | — |
| `DB_CONNECT_STRING` | Source PDB connect string | — |
| `BUSINESS_TZ_OFFSET` | Local timezone offset from UTC in hours | `5.5` |
| `BUSINESS_HOUR_START` | Business hours start (0–23 local hour) | `8` |
| `BUSINESS_HOUR_END` | Business hours end (0–23 local hour) | `20` |
| `OCI_GENAI_ENDPOINT` | OCI Generative AI inference endpoint URL | — |
| `OCI_GENAI_MODEL_ID` | OCI GenAI model identifier | — |
| `OCI_GENAI_API_KEY` | Bearer token / API key for OCI GenAI | — |
| `OCI_COMPARTMENT_ID` | OCI compartment OCID | — |

Install & start:
```bash
cd dbguard-processor
npm install
./start_server.sh   # or: node index.js
```
On startup, `initDB()` automatically creates/verifies all Autonomous Database tables and indexes idempotently and arms the midnight daily report scheduler.

### 4. Frontend Console (`dbguard-frontend`)
Update the API base URL in `dbguard-frontend/src/api/client.js` to point to your processor or API Gateway endpoint, then build and run:

```bash
cd dbguard-frontend
npm install
npm run dev         # Development server (Vite)
# Or for production:
npm run build
./start_server.sh   # Serves dist/ on port 5173 via PM2
```
