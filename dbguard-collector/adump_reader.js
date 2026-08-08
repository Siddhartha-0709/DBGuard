// /opt/dbguard/adump_reader.js

const fs = require('fs');
const path = require('path');
require('dotenv').config();

const ADUMP_PATH = process.env.ADUMP_PATH;
const ADUMP_STATE_FILE = '/opt/dbguard/last_adump.json';

const RELEVANT_ACTIONS = [
    'STARTUP', 'SHUTDOWN', 'CONNECT', 'DISCONNECT',
    'CREATE USER', 'DROP USER', 'ALTER USER',
    'GRANT', 'REVOKE'
];

function getLastReadState() {
    try {
        if (fs.existsSync(ADUMP_STATE_FILE)) {
            return JSON.parse(fs.readFileSync(ADUMP_STATE_FILE, 'utf8'));
        }
    } catch (e) {
        console.error('[ADump] Error reading state file:', e.message);
    }
    return { last_read_time: new Date(Date.now() - 60000).toISOString() };
}

function saveLastReadState(timestamp) {
    try {
        fs.writeFileSync(ADUMP_STATE_FILE, JSON.stringify({ last_read_time: timestamp }));
    } catch (e) {
        console.error('[ADump] Error saving state file:', e.message);
    }
}

function parseAudBlock(block, filename) {
    try {
        const timestampMatch = block.match(
            /(\w{3} \w{3} \d{1,2} \d{2}:\d{2}:\d{2} \d{4}[^\n]*)/
        );
        const actionMatch = block.match(/ACTION\s*:\[\d+\]\s*'([^']+)'/);
        const dbUserMatch = block.match(/DATABASE USER:\[\d+\]\s*'([^']+)'/);
        const statusMatch = block.match(/STATUS:\[\d+\]\s*'([^']+)'/);
        const userhostMatch = block.match(/USERHOST:\[\d+\]\s*'([^']+)'/);
        const clientUserMatch = block.match(/CLIENT USER:\[\d+\]\s*'([^']+)'/);
        const terminalMatch = block.match(/CLIENT TERMINAL:\[\d+\]\s*'([^']+)'/);
        const clientAddressMatch = block.match(/CLIENT ADDRESS:\[\d+\]\s*'([^']+)'/);
        const sessionIdMatch = block.match(/SESSIONID:\[\d+\]\s*'([^']+)'/);

        if (!actionMatch) return null;

        const action = actionMatch[1].trim().toUpperCase();

        // Filter only relevant actions
        const isRelevant = RELEVANT_ACTIONS.some(r => action.startsWith(r));
        if (!isRelevant) return null;

        const dbUser = dbUserMatch ? dbUserMatch[1].trim() : null;

        // Skip internal Oracle background process entries
        if (!dbUser || dbUser === '/' || dbUser === '') return null;

        const status = statusMatch ? statusMatch[1].trim() : '0';
        let eventTime = new Date().toISOString();

        if (timestampMatch) {
            const parsed = new Date(timestampMatch[1].replace(/\+\d{2}:\d{2}$/, '').trim());
            if (!isNaN(parsed.getTime())) {
                eventTime = parsed.toISOString();
            }
        }

        return {
            source: 'ADUMP',
            scn: null,
            event_time: eventTime,
            operation: action,
            schema: null,
            table_name: null,
            db_user: dbUser,
            sql_redo: action,
            sql_undo: null,
            client_ip: clientAddressMatch ? clientAddressMatch[1].trim() : null,
            client_host: userhostMatch ? userhostMatch[1].trim() : null,
            client_program: null,
            os_user: clientUserMatch ? clientUserMatch[1].trim() : null,
            terminal: terminalMatch ? terminalMatch[1].trim() : null,
            event_status: status === '0' ? 'SUCCESS' : 'FAILURE',
            sql_text: action,
            audit_policies: 'SYSDBA_AUDIT',
            session_id: sessionIdMatch ? sessionIdMatch[1].trim() : null,
            audit_file: path.basename(filename)
        };
    } catch (e) {
        return null;
    }
}

function collectAdumpEvents() {
    try {
        const state = getLastReadState();
        const lastReadTime = new Date(state.last_read_time);
        const now = new Date();
        const events = [];

        if (!fs.existsSync(ADUMP_PATH)) {
            console.log('[ADump] Adump path not found:', ADUMP_PATH);
            return [];
        }

        const files = fs.readdirSync(ADUMP_PATH)
            .filter(f => f.endsWith('.aud'))
            .map(f => ({
                name: f,
                fullPath: path.join(ADUMP_PATH, f),
                mtime: fs.statSync(path.join(ADUMP_PATH, f)).mtime
            }))
            .filter(f => f.mtime > lastReadTime)
            .sort((a, b) => a.mtime - b.mtime);

        for (const file of files) {
            const content = fs.readFileSync(file.fullPath, 'utf8');
            // Split by double newline to get individual audit blocks
            const blocks = content.split(/\n\n+/);
            for (const block of blocks) {
                if (block.trim().length === 0) continue;
                const event = parseAudBlock(block, file.name);
                if (event) events.push(event);
            }
        }

        saveLastReadState(now.toISOString());
        console.log(`[ADump] Captured ${events.length} adump event(s).`);
        return events;

    } catch (e) {
        console.error('[ADump] Error reading adump files:', e.message);
        return [];
    }
}

module.exports = { collectAdumpEvents };
