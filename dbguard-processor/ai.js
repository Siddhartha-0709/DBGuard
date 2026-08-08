// /opt/dbguard-processor/ai.js

const axios = require('axios');
require('dotenv').config();

const ENDPOINT = process.env.OCI_GENAI_ENDPOINT;
const MODEL_ID = process.env.OCI_GENAI_MODEL_ID;
const API_KEY = process.env.OCI_GENAI_API_KEY;
const COMPARTMENT_ID = process.env.OCI_COMPARTMENT_ID;

function buildPrompt(event, ruleResult) {
    return `You are a senior Oracle database security analyst. Analyze the following database event and provide a security assessment.

EVENT DETAILS:
- Operation: ${event.operation}
- Table: ${event.schema_name}.${event.table_name}
- Database User: ${event.db_user}
- Client Host: ${event.client_host || 'UNKNOWN'}
- Client Program: ${event.client_program || 'UNKNOWN'}
- OS User: ${event.os_user || 'UNKNOWN'}
- Event Time: ${event.event_time}
- Event Status: ${event.event_status}
- SQL Executed: ${event.sql_redo || 'N/A'}
- Previous State: ${event.sql_undo || 'N/A'}
- Is Repeated Event: ${event.is_repeated ? 'YES (count: ' + event.repeat_count + ')' : 'NO'}

RULE ENGINE FINDINGS:
- Top Rule Triggered: ${ruleResult.top_rule}
- Rule Description: ${ruleResult.top_description}
- All Rules Hit: ${ruleResult.hits.map(h => h.rule_name).join(', ')}
- Suggested Severity: ${ruleResult.top_severity}

Respond ONLY with a valid JSON object, no markdown, no explanation outside JSON:
{
    "severity": "<CRITICAL|HIGH|MEDIUM|LOW>",
    "severity_score": <number 0-100>,
    "narrative": "<2-3 sentence security narrative explaining what happened, why it is concerning, and what should be investigated>",
    "recommended_action": "<one specific action the security team should take>"
}`;
}

async function analyzeWithAI(event, ruleResult) {
    try {
        const prompt = buildPrompt(event, ruleResult);

        const payload = {
            compartmentId: COMPARTMENT_ID,
            servingMode: {
                servingType: 'ON_DEMAND',
                modelId: MODEL_ID
            },
            chatRequest: {
                apiFormat: 'GENERIC',
                messages: [
                    {
                        role: 'USER',
                        content: [
                            {
                                type: 'TEXT',
                                text: prompt
                            }
                        ]
                    }
                ],
                temperature: 0,
                topP: 1,
                maxTokens: 8000,
                isStream: false
            }
        };

        const response = await axios.post(ENDPOINT, payload, {
            headers: {
                'Content-Type': 'application/json',
                Authorization: `Bearer ${API_KEY}`
            },
            timeout: 30000
        });

        const raw = response?.data?.chatResponse?.choices?.[0]?.message?.content?.[0]?.text;
        console.log(`[AI] Raw response received from OCI GenAI for event ${event.event_id}`);
        // console.log('[AI] Full response:', JSON.stringify(response?.data, null, 2));
        // console.log('[AI] Raw response:', JSON.stringify(response?.data?.chatResponse?.choices?.[0]?.message, null, 2));

        if (!raw) throw new Error('Empty response from OCI GenAI');

        const cleaned = raw.replace(/```json/g, '').replace(/```/g, '').trim();
        const result = JSON.parse(cleaned);

        // Validate expected fields
        if (!result.severity || result.severity_score === undefined || !result.narrative) {
            throw new Error('Invalid AI response structure');
        }

        console.log(`[AI] Analyzed event → severity: ${result.severity} score: ${result.severity_score}`);
        return result;

    } catch (err) {
        console.error('[AI] Error:', err.message);
        // Fallback to rule engine result if AI fails
        return {
            severity: ruleResult.top_severity,
            severity_score: severityToScore(ruleResult.top_severity),
            narrative: `Rule engine detected: ${ruleResult.top_description}. AI analysis unavailable.`,
            recommended_action: 'Review event manually.'
        };
    }
}

function severityToScore(severity) {
    const map = { CRITICAL: 90, HIGH: 70, MEDIUM: 50, LOW: 20 };
    return map[severity] || 20;
}

module.exports = { analyzeWithAI };
