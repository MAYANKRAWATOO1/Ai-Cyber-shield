/**
 * =============================================================
 *  AI-DRIVEN CYBERSECURITY SYSTEM — GENERATIVE AI MODULE
 *  File: genai.js
 *  Subject: Generative AI / Natural Language Generation
 * =============================================================
 *
 * PURPOSE:
 *   Generate intelligent, human-readable alert messages based on
 *   the prediction result + request metadata.
 *
 * HOW IT WORKS:
 *   - Uses a prompt-template approach (rule-based NLG)
 *   - Can be swapped with OpenAI API by uncommenting Section B
 *   - Returns a descriptive alert string for each threat
 *
 * OPTIONAL OpenAI integration is provided in commented code below.
 */

// ═══════════════════════════════════════════════════════════════
//  SECTION A — RULE-BASED GENERATIVE ALERT (default, no API key)
// ═══════════════════════════════════════════════════════════════

/**
 * Categorise the threat type based on feature values.
 * This mirrors what a security analyst would classify manually.
 */
function classifyThreatType(data) {
  const { login_attempts, request_rate, ip_type } = data;

  if (login_attempts >= 10 && ip_type === 1) {
    return "Brute-Force Login Attack";
  }
  if (request_rate >= 50) {
    return "DDoS / Rate-Flood Attack";
  }
  if (ip_type === 1 && request_rate >= 20) {
    return "Suspicious Automated Bot";
  }
  if (ip_type === 1) {
    return "Unknown IP Activity";
  }
  return "Anomalous Traffic";
}

/**
 * Pick severity label based on ML confidence score.
 */
function getSeverity(confidence) {
  if (confidence >= 90) return "CRITICAL";
  if (confidence >= 75) return "HIGH";
  if (confidence >= 60) return "MEDIUM";
  return "LOW";
}

/**
 * Generate a full, readable alert message.
 * @param {object} predictionResult - result object from predict.py
 * @param {string} ip               - the source IP address
 * @returns {object} alert object with message, severity, threat type
 */
function generateAlert(predictionResult, ip = "Unknown") {
  const { label, confidence, input } = predictionResult;

  // Only generate alerts for actual attacks
  if (label !== "ATTACK") {
    return {
      type:     "INFO",
      severity: "NONE",
      message:  `✅ Normal traffic detected from ${ip}. No action required.`,
      timestamp: new Date().toISOString()
    };
  }

  const threatType = classifyThreatType(input);
  const severity   = getSeverity(confidence);

  // Build the alert using prompt-style template
  // (Think of this as a "prompt" filled with dynamic variables)
  const templates = [
    `🚨 [${severity}] ${threatType} detected from IP ${ip}. ` +
    `Login attempts: ${input.login_attempts}, ` +
    `Request rate: ${input.request_rate}/s. ` +
    `Source IP is ${input.ip_type === 1 ? "UNKNOWN/SUSPICIOUS" : "KNOWN"}. ` +
    `ML Confidence: ${confidence}%. IP has been automatically blocked.`,

    `⚠️  SECURITY ALERT — ${threatType} | Source: ${ip} | ` +
    `Severity: ${severity} | Confidence: ${confidence}% | ` +
    `Attempts: ${input.login_attempts} | Rate: ${input.request_rate} req/s | ` +
    `Action: BLOCKED + LOGGED`,

    `🔴 Threat Identified: ${threatType} originating from ${ip}. ` +
    `Attack indicators — high login frequency (${input.login_attempts} attempts) ` +
    `and abnormal request rate (${input.request_rate}/s). ` +
    `Automated response triggered: IP blocked, admin alerted.`
  ];

  // Rotate templates to add variety (like a generative model would)
  const msgIndex = Math.floor(Math.random() * templates.length);

  return {
    type:       "ATTACK",
    severity,
    threatType,
    message:    templates[msgIndex],
    ip,
    confidence,
    timestamp:  new Date().toISOString(),
    features:   input
  };
}

// ═══════════════════════════════════════════════════════════════
//  SECTION B — OPTIONAL OpenAI API INTEGRATION
//  Uncomment and set your OPENAI_API_KEY env variable to use.
// ═══════════════════════════════════════════════════════════════
/*
const { OpenAI } = require("openai");
const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });

async function generateAlertWithGPT(predictionResult, ip = "Unknown") {
  const { label, confidence, input } = predictionResult;

  const prompt = `
    You are a cybersecurity AI analyst.
    A network monitoring system has detected the following activity:
    - Source IP: ${ip}
    - Login attempts: ${input.login_attempts}
    - Request rate: ${input.request_rate} requests/second
    - IP type: ${input.ip_type === 1 ? "Unknown/Suspicious" : "Known/Trusted"}
    - ML Prediction: ${label} (Confidence: ${confidence}%)

    Write a concise, professional security alert message (2-3 sentences max).
    Include the threat type, risk level, and recommended action.
  `;

  const response = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "user", content: prompt }],
    max_tokens: 150
  });

  return {
    type:      label,
    message:   response.choices[0].message.content.trim(),
    ip,
    confidence,
    timestamp: new Date().toISOString()
  };
}
*/

module.exports = { generateAlert };
