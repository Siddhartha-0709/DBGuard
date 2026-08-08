// // /opt/dbguard/collector.js
// // Phase 1b — LogMiner demoted to SQL_UNDO enrichment only.
// // Primary collection now handled entirely by audit_fetcher.js (Unified Audit Trail).
// //
// // What this does now:
// //   Given a list of DML events from audit_fetcher, query LogMiner for the
// //   SQL_UNDO (before-image) of matching UPDATE/DELETE events so the processor
// //   can show "what the row looked like before this change."
// //
// // What this no longer does:
// //   - Primary event collection
// //   - SCN file management as main state tracker
// //   - DDL capture (audit trail handles this better)

// const oracledb = require('oracledb');
// const fs = require('fs');
// require('dotenv').config();

// const SCN_FILE = process.env.SCN_FILE || '/opt/dbguard/last_scn.json';

// // ─── SCN STATE ────────────────────────────────────────────────────────────────

// function getLastSCN() {
//     try {
//         if (fs.existsSync(SCN_FILE)) {
//             const data = JSON.parse(fs.readFileSync(SCN_FILE, 'utf8'));
//             const scn = parseInt(data.last_scn, 10);
//             if (!isNaN(scn) && scn > 0) return scn;
//         }
//     } catch (e) {
//         console.error('[LogMiner] Error reading SCN file:', e.message);
//     }
//     return null;
// }

// function saveLastSCN(scn) {
//     if (!scn || isNaN(scn)) return; // Never write garbage
//     try {
//         fs.writeFileSync(SCN_FILE, JSON.stringify({
//             last_scn: scn,
//             updated_at: new Date().toISOString()
//         }));
//     } catch (e) {
//         console.error('[LogMiner] Error saving SCN file:', e.message);
//     }
// }

// // ─── LOG FILE HELPERS ─────────────────────────────────────────────────────────

// async function getArchivedLogs(conn, startSCN) {
//     const result = await conn.execute(
//         `SELECT NAME
//          FROM V$ARCHIVED_LOG
//          WHERE NEXT_CHANGE# >= :startScn
//            AND STANDBY_DEST = 'NO'
//            AND STATUS       = 'A'
//            AND NAME         IS NOT NULL
//          ORDER BY SEQUENCE#`,
//         { startScn: startSCN }
//     );
//     return result.rows.map(r => r[0]);
// }

// async function getCurrentOnlineLog(conn) {
//     const result = await conn.execute(
//         `SELECT L.MEMBER
//          FROM V$LOG LOG
//          JOIN V$LOGFILE L ON LOG.GROUP# = L.GROUP#
//          WHERE LOG.STATUS = 'CURRENT'
//            AND ROWNUM = 1`
//     );
//     return result.rows.length > 0 ? result.rows[0][0] : null;
// }

// // ─── LOGMINER UNDO ENRICHMENT ─────────────────────────────────────────────────
// //
// // Called from index.js AFTER audit events are fetched.
// // auditEvents: array of events from audit_fetcher (already categorized)
// //
// // Returns a Map: { "<db_user>|<object_name>|<scn>" => sql_undo }
// // index.js uses this map to attach sql_undo to matching audit events.

// async function fetchUndoForEvents(auditEvents) {
//     // Only worth running if we have UPDATE or DELETE events with SCN
//     const undoCandidates = auditEvents.filter(e =>
//         ['UPDATE', 'DELETE'].includes(e.operation) && e.scn
//     );
//     // console.log('LOGMINER - 1 -->>', undoCandidates);
//     // console.log('LOGMINER - 2 -->>', undoCandidates.scn);

//     if (undoCandidates.length === 0) {
//         return new Map();
//     }

//     // Determine SCN range needed
//     const scns = undoCandidates.map(e => parseInt(e.scn)).filter(s => !isNaN(s));
//     const minSCN = Math.min(...scns);
//     const maxSCN = Math.max(...scns);

//     // console.log('LOGMINER - 3 --->> Min Max SCN', minSCN, ' ', maxSCN);
//     let conn;
//     // currentSCN declared here so it's accessible in catch
//     let currentSCN = null;

//     try {
//         // LogMiner MUST connect to CDB
//         conn = await oracledb.getConnection({
//             user: process.env.DB_USER,
//             password: process.env.DB_PASSWORD,
//             connectString: process.env.DB_CONNECT_STRING_CDB
//         });

//         const scnResult = await conn.execute(`SELECT CURRENT_SCN FROM V$DATABASE`);
//         currentSCN = scnResult.rows[0][0];

//         // In fetchUndoForEvents — widen the range
//         const startSCN = minSCN - 500;   // was minSCN - 1
//         const endSCN = Math.min(maxSCN + 500, currentSCN);  // was maxSCN + 1

//         const archivedLogs = await getArchivedLogs(conn, startSCN);
//         const onlineLog = await getCurrentOnlineLog(conn);

//         const logFiles = [...archivedLogs];
//         if (onlineLog && !logFiles.includes(onlineLog)) {
//             logFiles.push(onlineLog);
//         }

//         if (logFiles.length === 0) {
//             console.log('[LogMiner] No log files found for UNDO enrichment range.');
//             return new Map();
//         }


//         // Before Registering Log Files we need to check if they exists in System, if they dont exist, then we have to download from object storage using OCI CLI and place it in some location then feed those log files into LogMiner and Delete them after capturing. 


//         // Register log files
//         for (let i = 0; i < logFiles.length; i++) {
//             const option = i === 0 ? 'DBMS_LOGMNR.NEW' : 'DBMS_LOGMNR.ADDFILE';
//             await conn.execute(
//                 `BEGIN DBMS_LOGMNR.ADD_LOGFILE(LOGFILENAME => :f, OPTIONS => ${option}); END;`,
//                 { f: logFiles[i] }
//             );
//         }

//         await conn.execute(
//             `BEGIN
//                 DBMS_LOGMNR.START_LOGMNR(
//                     STARTSCN => :startScn,
//                     ENDSCN   => :endScn,
//                     OPTIONS  => DBMS_LOGMNR.DICT_FROM_ONLINE_CATALOG +
//                                 DBMS_LOGMNR.NO_ROWID_IN_STMT +
//                                 DBMS_LOGMNR.COMMITTED_DATA_ONLY
//                 );
//              END;`,
//             { startScn: startSCN, endScn: endSCN }
//         );


//         const debugResult = await conn.execute(
//             `SELECT SCN, OPERATION, SEG_OWNER, TABLE_NAME, SQL_UNDO
//                 FROM V$LOGMNR_CONTENTS
//                 WHERE OPERATION IN ('UPDATE', 'DELETE')
//                     AND SQL_UNDO IS NOT NULL
//                     AND ROWNUM <= 20
//                 ORDER BY SCN`,
//             {},
//             { outFormat: oracledb.OUT_FORMAT_OBJECT }
//         );

//         // console.log('[LogMiner DEBUG] Raw rows in range:', JSON.stringify(debugResult.rows, null, 2));

//         // Fetch only UPDATE/DELETE with SQL_UNDO — no schema filter (Option B)
//         const result = await conn.execute(
//             `SELECT SCN, OPERATION, SEG_OWNER, TABLE_NAME, USERNAME, SQL_UNDO
//                FROM V$LOGMNR_CONTENTS
//               WHERE 1=1
//                 AND OPERATION IN ('UPDATE', 'DELETE')
//                 AND SQL_UNDO IS NOT NULL
//                 AND SEG_OWNER NOT IN ('SYS', 'SYSTEM', 'AUDSYS', 'DBSNMP', 'MDSYS', 'ORDSYS')
//                 AND TABLE_NAME NOT IN ('AUD$UNIFIED', 'AUD$', 'FGA_LOG$', 'SCHEDULER$_JOB_RUN_DETAILS')
//                 ORDER BY SCN`,
//             {},
//             { outFormat: oracledb.OUT_FORMAT_OBJECT, fetchArraySize: 200 }
//         );

//         await conn.execute(`BEGIN DBMS_LOGMNR.END_LOGMNR(); END;`);

//         // Build lookup map: "user|table|scn" → sql_undo
//         const undoMap = new Map();
//         for (const r of result.rows) {
//             const key = `${r.SEG_OWNER}|${r.TABLE_NAME}|${r.SCN}`;
//             undoMap.set(key, r.SQL_UNDO || null);
//         }

//         saveLastSCN(currentSCN);
//         console.log(`[LogMiner] UNDO enrichment: ${undoMap.size} undo record(s) fetched.`);
//         return undoMap;

//     } catch (err) {
//         console.error('[LogMiner] UNDO enrichment error:', err.message);
//         // Only save SCN if we got a valid one before the error
//         if (currentSCN) saveLastSCN(currentSCN);
//         return new Map();
//     } finally {
//         if (conn) {
//             try { await conn.close(); } catch (e) {
//                 console.error('[LogMiner] Error closing connection:', e.message);
//             }
//         }
//     }
// }

// module.exports = { fetchUndoForEvents };


// /opt/dbguard/collector.js
// Phase 1c — LogMiner UNDO enrichment with OCI Object Storage fallback.
//
// If an archive log needed for UNDO enrichment is no longer on local disk
// (deleted after upload to OCI Object Storage), this module:
//   1. Detects the missing file via fs.existsSync()
//   2. Derives the OCI object key from the local path (strips BASE_ARCHIVE_PATH)
//   3. Downloads the file to /tmp/dbguard_archlogs/ using OCI CLI
//   4. Feeds it into LogMiner
//   5. Deletes the downloaded file after LogMiner session ends
//
// LogMiner runs per-date-batch to keep memory bounded — we never load
// 10 days of logs into a single session. Each batch: download → mine → cleanup.

const oracledb = require('oracledb');
const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

require('dotenv').config();

// ─── CONFIG ───────────────────────────────────────────────────────────────────

const SCN_FILE = process.env.SCN_FILE || '/opt/dbguard/last_scn.json';
const BASE_ARCHIVE_PATH = process.env.BASE_ARCHIVE_PATH || '/u01/app/oracle/archivelog/ORCLCDB/archivelog';
const OCI_BUCKET = process.env.OCI_BUCKET || 'DB19cArchiveLogs';
const OCI_REGION = process.env.OCI_REGION || 'ap-hyderabad-1';
const OCI_CLI = process.env.OCI_CLI || '/usr/bin/oci';
const TMP_DOWNLOAD_DIR = process.env.TMP_DOWNLOAD_DIR || '/tmp/dbguard_archlogs';

// ─── SCN STATE ────────────────────────────────────────────────────────────────

function getLastSCN() {
    try {
        if (fs.existsSync(SCN_FILE)) {
            const data = JSON.parse(fs.readFileSync(SCN_FILE, 'utf8'));
            const scn = parseInt(data.last_scn, 10);
            if (!isNaN(scn) && scn > 0) return scn;
        }
    } catch (e) {
        console.error('[LogMiner] Error reading SCN file:', e.message);
    }
    return null;
}

function saveLastSCN(scn) {
    if (!scn || isNaN(scn)) return;
    try {
        fs.writeFileSync(SCN_FILE, JSON.stringify({
            last_scn: scn,
            updated_at: new Date().toISOString()
        }));
    } catch (e) {
        console.error('[LogMiner] Error saving SCN file:', e.message);
    }
}

// ─── TMP DIR SETUP ────────────────────────────────────────────────────────────

function ensureTmpDir() {
    if (!fs.existsSync(TMP_DOWNLOAD_DIR)) {
        fs.mkdirSync(TMP_DOWNLOAD_DIR, { recursive: true });
        console.log(`[OCI Download] Created temp dir: ${TMP_DOWNLOAD_DIR}`);
    }
}

// ─── OCI DOWNLOAD ─────────────────────────────────────────────────────────────
//
// Derives the OCI object key from the local archive log path by stripping
// BASE_ARCHIVE_PATH. Example:
//   localPath : /u01/app/oracle/archivelog/ORCLCDB/archivelog/2026_06_08/o1_mf_1_88_o2dkss8r_.arc
//   objectKey : 2026_06_08/o1_mf_1_88_o2dkss8r_.arc
//
// Downloads to: /tmp/dbguard_archlogs/2026_06_08/o1_mf_1_88_o2dkss8r_.arc
// Returns the local tmp path on success, null on failure.

function deriveObjectKey(localPath) {
    // Normalize both paths so trailing slashes don't matter
    const base = BASE_ARCHIVE_PATH.replace(/\/$/, '');
    const key = localPath.replace(base + '/', '');
    return key; // e.g. "2026_06_08/o1_mf_1_88_o2dkss8r_.arc"
}

function downloadFromOCI(localPath) {
    const objectKey = deriveObjectKey(localPath);
    const destPath = path.join(TMP_DOWNLOAD_DIR, objectKey);
    const destDir = path.dirname(destPath);

    // Ensure per-date subdirectory exists inside tmp
    if (!fs.existsSync(destDir)) {
        fs.mkdirSync(destDir, { recursive: true });
    }

    const cmd = [
        OCI_CLI, 'os object get',
        '--bucket-name', OCI_BUCKET,
        '--region', OCI_REGION,
        '--name', `"${objectKey}"`,
        '--file', `"${destPath}"`
    ].join(' ');

    console.log(`[OCI Download] File not on local disk — downloading from OCI...`);
    console.log(`[OCI Download] Object key : ${objectKey}`);
    console.log(`[OCI Download] Destination: ${destPath}`);
    console.log(`[OCI Download] Command    : ${cmd}`);

    try {
        execSync(cmd, {
            stdio: 'pipe',   // capture stdout/stderr — don't dump to console raw
            timeout: 300000  // 5 min timeout per file (~200MB)
        });
        console.log(`[OCI Download] SUCCESS: ${objectKey} → ${destPath}`);
        return destPath;
    } catch (err) {
        console.error(`[OCI Download] FAILED for ${objectKey}:`, err.message);
        // Clean up partial download if it exists
        if (fs.existsSync(destPath)) {
            fs.unlinkSync(destPath);
            console.log(`[OCI Download] Cleaned up partial file: ${destPath}`);
        }
        return null;
    }
}

// ─── CLEANUP DOWNLOADED FILES ─────────────────────────────────────────────────
//
// Called after LogMiner session ends for each batch.
// Only deletes files WE downloaded — never touches original local archive logs.

function cleanupDownloadedFiles(downloadedFiles) {
    if (downloadedFiles.length === 0) return;

    console.log(`[Cleanup] Deleting ${downloadedFiles.length} downloaded file(s) from tmp...`);
    for (const filePath of downloadedFiles) {
        try {
            if (fs.existsSync(filePath)) {
                fs.unlinkSync(filePath);
                console.log(`[Cleanup] Deleted: ${filePath}`);
            }
        } catch (err) {
            console.error(`[Cleanup] Failed to delete ${filePath}:`, err.message);
        }
    }
}

// ─── LOG FILE HELPERS ─────────────────────────────────────────────────────────

async function getCurrentSCN(conn) {
    const result = await conn.execute(`SELECT CURRENT_SCN FROM V$DATABASE`);
    return result.rows[0][0];
}

async function getCurrentOnlineLog(conn) {
    const result = await conn.execute(
        `SELECT L.MEMBER
         FROM V$LOG LOG
         JOIN V$LOGFILE L ON LOG.GROUP# = L.GROUP#
         WHERE LOG.STATUS = 'CURRENT'
           AND ROWNUM = 1`
    );
    return result.rows.length > 0 ? result.rows[0][0] : null;
}

// Fetch archive log metadata (NAME, FIRST_CHANGE#, NEXT_CHANGE#, SEQUENCE#)
// for a given SCN range. V$ARCHIVED_LOG retains entries even after the file
// is physically deleted/moved — so this works even for logs on OCI.

async function getArchivedLogMetadata(conn, startSCN, endSCN) {
    const result = await conn.execute(
        `SELECT NAME, FIRST_CHANGE#, NEXT_CHANGE#, SEQUENCE#
         FROM V$ARCHIVED_LOG
         WHERE NEXT_CHANGE# >= :startScn
           AND FIRST_CHANGE# <= :endScn
           AND STANDBY_DEST = 'NO'
           AND STATUS = 'A'
           AND NAME IS NOT NULL
         ORDER BY SEQUENCE#`,
        { startScn: startSCN, endScn: endSCN },
        { outFormat: oracledb.OUT_FORMAT_OBJECT }
    );
    return result.rows; // Array of { NAME, FIRST_CHANGE#, NEXT_CHANGE#, SEQUENCE# }
}

// ─── GROUP LOG FILES BY DATE ───────────────────────────────────────────────────
//
// Groups archive log metadata by the date folder extracted from the NAME path.
// Example NAME: /u01/app/oracle/archivelog/ORCLCDB/archivelog/2026_06_08/o1_mf_1_88_.arc
// → date key: "2026_06_08"
//
// This allows us to process one day's worth of logs per LogMiner session,
// bounding memory usage even when catching up after a 7-10 day outage.

function groupLogsByDate(logMetadata) {
    const groups = new Map(); // "YYYY_MM_DD" → [{ NAME, FIRST_CHANGE#, ... }]

    for (const log of logMetadata) {
        // Extract date folder from path — it's always the second-to-last segment
        const parts = log.NAME.split('/');
        const dateFolder = parts[parts.length - 2]; // e.g. "2026_06_08"

        if (!groups.has(dateFolder)) {
            groups.set(dateFolder, []);
        }
        groups.get(dateFolder).push(log);
    }

    // Sort by date ascending so we process oldest logs first
    const sorted = new Map([...groups.entries()].sort());
    console.log(`[LogMiner] Grouped into ${sorted.size} date batch(es):`, [...sorted.keys()]);
    return sorted;
}

// ─── RESOLVE LOG FILES FOR BATCH ──────────────────────────────────────────────
//
// For each log file in the batch:
//   - If it exists locally → use it as-is
//   - If not → download from OCI Object Storage → use tmp path
//
// Returns:
//   resolvedPaths    : array of local paths to feed to LogMiner (local or tmp)
//   downloadedFiles  : array of tmp paths that WE downloaded (to delete after)

async function resolveLogFiles(batchLogs) {
    const resolvedPaths = [];
    const downloadedFiles = [];

    ensureTmpDir();

    for (const log of batchLogs) {
        const localPath = log.NAME;

        if (fs.existsSync(localPath)) {
            console.log(`[LogMiner] Local file found: ${localPath}`);
            resolvedPaths.push(localPath);
        } else {
            console.log(`[LogMiner] Local file NOT found: ${localPath}`);
            const tmpPath = downloadFromOCI(localPath);

            if (tmpPath) {
                resolvedPaths.push(tmpPath);
                downloadedFiles.push(tmpPath); // track for cleanup
            } else {
                // If download fails, we skip this log file (best-effort)
                // LogMiner may still find undo in the remaining logs of this batch
                console.warn(`[LogMiner] Skipping log file (download failed): ${localPath}`);
            }
        }
    }

    console.log(`[LogMiner] Resolved ${resolvedPaths.length}/${batchLogs.length} log file(s) for this batch.`);
    console.log(`[LogMiner] Downloaded ${downloadedFiles.length} file(s) from OCI for this batch.`);
    return { resolvedPaths, downloadedFiles };
}

// ─── RUN LOGMINER ON ONE BATCH ────────────────────────────────────────────────
//
// Adds resolved log files, starts LogMiner, queries V$LOGMNR_CONTENTS,
// ends the session, then cleans up any downloaded files.
// Returns a partial undoMap for this batch.

async function runLogMinerBatch(conn, batchLogs, dateLabel) {
    const { resolvedPaths, downloadedFiles } = await resolveLogFiles(batchLogs);

    if (resolvedPaths.length === 0) {
        console.warn(`[LogMiner] No log files available for batch ${dateLabel} — skipping.`);
        return new Map();
    }

    // Determine SCN range for this batch from metadata
    const batchStartSCN = Math.min(...batchLogs.map(l => parseInt(l['FIRST_CHANGE#'])));
    const batchEndSCN = Math.max(...batchLogs.map(l => parseInt(l['NEXT_CHANGE#'])));

    console.log(`[LogMiner] Starting session for batch: ${dateLabel}`);
    console.log(`[LogMiner] SCN range: ${batchStartSCN} → ${batchEndSCN}`);
    console.log(`[LogMiner] Log files (${resolvedPaths.length}):`, resolvedPaths);

    let batchUndoMap = new Map();

    try {
        // Register log files with LogMiner
        for (let i = 0; i < resolvedPaths.length; i++) {
            const option = i === 0 ? 'DBMS_LOGMNR.NEW' : 'DBMS_LOGMNR.ADDFILE';
            console.log(`[LogMiner] Adding log file [${i + 1}/${resolvedPaths.length}]: ${resolvedPaths[i]}`);
            await conn.execute(
                `BEGIN DBMS_LOGMNR.ADD_LOGFILE(LOGFILENAME => :f, OPTIONS => ${option}); END;`,
                { f: resolvedPaths[i] }
            );
        }

        // Start LogMiner session
        console.log(`[LogMiner] Starting LogMiner (COMMITTED_DATA_ONLY + DICT_FROM_ONLINE_CATALOG)...`);
        await conn.execute(
            `BEGIN
                DBMS_LOGMNR.START_LOGMNR(
                    STARTSCN => :startScn,
                    ENDSCN   => :endScn,
                    OPTIONS  => DBMS_LOGMNR.DICT_FROM_ONLINE_CATALOG +
                                DBMS_LOGMNR.NO_ROWID_IN_STMT +
                                DBMS_LOGMNR.COMMITTED_DATA_ONLY
                );
             END;`,
            { startScn: batchStartSCN, endScn: batchEndSCN }
        );

        // Query for UPDATE/DELETE UNDO records
        console.log(`[LogMiner] Querying V$LOGMNR_CONTENTS for UNDO records...`);
        const result = await conn.execute(
            `SELECT SCN, OPERATION, SEG_OWNER, TABLE_NAME, SQL_UNDO
               FROM V$LOGMNR_CONTENTS
              WHERE OPERATION IN ('UPDATE', 'DELETE')
                AND SQL_UNDO IS NOT NULL
                AND SEG_OWNER NOT IN ('SYS', 'SYSTEM', 'AUDSYS', 'DBSNMP', 'MDSYS', 'ORDSYS')
                AND TABLE_NAME NOT IN ('AUD$UNIFIED', 'AUD$', 'FGA_LOG$', 'SCHEDULER$_JOB_RUN_DETAILS')
              ORDER BY SCN`,
            {},
            { outFormat: oracledb.OUT_FORMAT_OBJECT, fetchArraySize: 500 }
        );


        for (const r of result.rows) {
            const key = `${r.SEG_OWNER}|${r.TABLE_NAME}|${r.SCN}`;
            if (!batchUndoMap.has(key)) {
                batchUndoMap.set(key, []);
            }
            batchUndoMap.get(key).push(r.SQL_UNDO || null);
        }

        console.log(`[LogMiner] Batch ${dateLabel}: found ${batchUndoMap.size} UNDO record(s).`);

        // End LogMiner session
        await conn.execute(`BEGIN DBMS_LOGMNR.END_LOGMNR(); END;`);
        console.log(`[LogMiner] Session ended for batch: ${dateLabel}`);

    } catch (err) {
        console.error(`[LogMiner] Error in batch ${dateLabel}:`, err.message);

        // Attempt to end LogMiner gracefully even on error
        try {
            await conn.execute(`BEGIN DBMS_LOGMNR.END_LOGMNR(); END;`);
            console.log(`[LogMiner] Session ended (after error) for batch: ${dateLabel}`);
        } catch (endErr) {
            console.error(`[LogMiner] Could not end LogMiner session:`, endErr.message);
        }
    } finally {
        // ALWAYS clean up downloaded files — even if LogMiner errored
        cleanupDownloadedFiles(downloadedFiles);
    }

    return batchUndoMap;
}

// ─── MAIN EXPORT: fetchUndoForEvents ─────────────────────────────────────────
//
// Called from index.js after UAT events are fetched.
// Processes UPDATE/DELETE events in date-ordered batches.
// Returns a merged Map: { "SEG_OWNER|TABLE_NAME|SCN" → sql_undo }

async function fetchUndoForEvents(auditEvents) {

    // Only worth running if we have UPDATE or DELETE events with SCN
    const undoCandidates = auditEvents.filter(e =>
        ['UPDATE', 'DELETE'].includes(e.operation) && e.scn
    );

    if (undoCandidates.length === 0) {
        console.log('[LogMiner] No UPDATE/DELETE candidates — skipping UNDO enrichment.');
        return new Map();
    }

    console.log(`[LogMiner] UNDO enrichment requested for ${undoCandidates.length} event(s).`);

    // Determine overall SCN range across all candidates
    const scns = undoCandidates.map(e => parseInt(e.scn)).filter(s => !isNaN(s));
    const minSCN = Math.min(...scns) - 500; // widen slightly for safety
    const maxSCN = Math.max(...scns) + 500;

    console.log(`[LogMiner] Overall SCN range needed: ${minSCN} → ${maxSCN}`);

    let conn;
    let currentSCN = null;
    const mergedUndoMap = new Map();

    try {
        // LogMiner MUST connect to CDB root
        conn = await oracledb.getConnection({
            user: process.env.DB_USER,
            password: process.env.DB_PASSWORD,
            connectString: process.env.DB_CONNECT_STRING_CDB
        });

        currentSCN = await getCurrentSCN(conn);
        console.log(`[LogMiner] Current DB SCN: ${currentSCN}`);

        const endSCN = Math.min(maxSCN, currentSCN);

        // ── Step 1: Get ALL archive log metadata for the SCN range from V$ARCHIVED_LOG
        //    This works even for logs already deleted locally and moved to OCI —
        //    Oracle keeps the catalog entry, just the file is gone from disk.
        const logMetadata = await getArchivedLogMetadata(conn, minSCN, endSCN);
        console.log(`[LogMiner] V$ARCHIVED_LOG returned ${logMetadata.length} log file(s) covering this range.`);

        if (logMetadata.length === 0) {
            console.log('[LogMiner] No archived logs found — checking online redo log for recent SCNs...');
            const onlineLog = await getCurrentOnlineLog(conn);
            if (!onlineLog) {
                console.warn('[LogMiner] No online redo log found either — cannot enrich UNDO.');
                return new Map();
            }
            console.log(`[LogMiner] Using online redo log only: ${onlineLog}`);
            logMetadata.push({
                NAME: onlineLog,
                'FIRST_CHANGE#': minSCN,
                'NEXT_CHANGE#': currentSCN,
                'SEQUENCE#': 9999999
            });
        }

        // ── Step 2: Add online redo log if needed (covers the very latest SCNs)
        const onlineLog = await getCurrentOnlineLog(conn);
        if (onlineLog) {
            // Only add if not already represented
            const lastLogNextSCN = Math.max(...logMetadata.map(l => parseInt(l['NEXT_CHANGE#'])));
            if (endSCN > lastLogNextSCN) {
                console.log(`[LogMiner] Adding online redo log for recent SCNs: ${onlineLog}`);
                // We inject it as a synthetic metadata entry so groupByDate handles it
                logMetadata.push({
                    NAME: onlineLog,
                    'FIRST_CHANGE#': lastLogNextSCN,
                    'NEXT_CHANGE#': currentSCN,
                    'SEQUENCE#': 9999999 // sorted last
                });
            }
        }

        // ── Step 3: Group logs by date folder → process one batch at a time
        const dateBatches = groupLogsByDate(logMetadata);

        for (const [dateLabel, batchLogs] of dateBatches) {
            console.log(`\n[LogMiner] ── Processing batch: ${dateLabel} (${batchLogs.length} log file(s)) ──`);

            const batchMap = await runLogMinerBatch(conn, batchLogs, dateLabel);

            // Merge batch results into the overall map
            for (const [key, undo] of batchMap) {
                mergedUndoMap.set(key, undo);
            }

            console.log(`[LogMiner] Running total UNDO records: ${mergedUndoMap.size}`);
        }

        saveLastSCN(currentSCN);
        console.log(`\n[LogMiner] UNDO enrichment complete. Total records: ${mergedUndoMap.size}`);
        return mergedUndoMap;

    } catch (err) {
        console.error('[LogMiner] Fatal error in fetchUndoForEvents:', err.message);
        if (currentSCN) saveLastSCN(currentSCN);
        return new Map();
    } finally {
        if (conn) {
            try { await conn.close(); } catch (e) {
                console.error('[LogMiner] Error closing connection:', e.message);
            }
        }
    }
}

module.exports = { fetchUndoForEvents };