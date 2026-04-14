/**
 * =============================================================
 *  AI-DRIVEN CYBERSECURITY SYSTEM — AUTOMATED RESPONSE MODULE
 *  File: rules.js
 *  Subject: Automated Response / Rule Engine
 * =============================================================
 *
 * PURPOSE:
 *   - Maintain a blacklist of blocked IP addresses (in-memory)
 *   - Provide functions to block/unblock IPs
 *   - Log security events
 *   - Apply rule-based automated responses
 *
 * RULE LOGIC:
 *   IF prediction == "ATTACK"  → block IP + generate alert + log event
 *   IF prediction == "NORMAL"  → allow + log event
 *   IF IP already blocked      → reject immediately (no ML needed)
 */

// ── In-Memory Blacklist ───────────────────────────────────────────────────────
// In production, replace with MongoDB / Redis for persistence.
// Structure: { "192.168.1.1": { blockedAt, reason, severity } }
const blacklist = new Map();

// ── Event Log ─────────────────────────────────────────────────────────────────
// Stores last 500 events in memory (circular buffer style)
const MAX_LOG_SIZE = 500;
const eventLog = [];

// ── RULE ENGINE ───────────────────────────────────────────────────────────────

/**
 * MAIN RULE: Process a prediction result and take automated action.
 *
 * @param {string} ip                - source IP address
 * @param {object} predictionResult  - output from predict.py
 * @param {object} alertObj          - output from genai.js generateAlert()
 * @returns {object} response describing the action taken
 */
function applyRules(ip, predictionResult, alertObj) {

  const timestamp = new Date().toISOString();

  // ── RULE 0: Is IP already blocked? ─────────────────────────────────────────
  // Check before even running ML — saves processing time
  if (blacklist.has(ip)) {
    const blockInfo = blacklist.get(ip);
    const entry = {
      action:    "BLOCKED_PREEMPTIVE",
      ip,
      reason:    "IP is on the blacklist",
      blockedAt: blockInfo.blockedAt,
      timestamp
    };
    logEvent(entry);
    return entry;
  }

  // ── RULE 1: Attack detected → Block IP ─────────────────────────────────────
  if (predictionResult.label === "ATTACK") {
    // Add to blacklist
    blacklist.set(ip, {
      blockedAt: timestamp,
      reason:    alertObj.threatType || "ML-detected attack",
      severity:  alertObj.severity   || "HIGH",
      confidence: predictionResult.confidence
    });

    // Print alert to server console (visible in terminal)
    console.log("\n" + "═".repeat(60));
    console.log(`🚨  ATTACK DETECTED & BLOCKED`);
    console.log(`    IP        : ${ip}`);
    console.log(`    Threat    : ${alertObj.threatType}`);
    console.log(`    Severity  : ${alertObj.severity}`);
    console.log(`    Confidence: ${predictionResult.confidence}%`);
    console.log(`    Time      : ${timestamp}`);
    console.log("─".repeat(60));
    console.log(`    ALERT: ${alertObj.message}`);
    console.log("═".repeat(60) + "\n");

    const entry = {
      action:     "BLOCKED",
      ip,
      threatType: alertObj.threatType,
      severity:   alertObj.severity,
      confidence: predictionResult.confidence,
      alert:      alertObj.message,
      timestamp
    };
    logEvent(entry);
    return entry;
  }

  // ── RULE 2: Normal traffic → Allow ─────────────────────────────────────────
  const entry = {
    action:    "ALLOWED",
    ip,
    message:   alertObj.message,
    confidence: predictionResult.confidence,
    timestamp
  };
  logEvent(entry);
  return entry;
}

// ── HELPER FUNCTIONS ──────────────────────────────────────────────────────────

/**
 * Add an event to the in-memory log.
 * Keeps only the last MAX_LOG_SIZE events.
 */
function logEvent(entry) {
  eventLog.push(entry);
  if (eventLog.length > MAX_LOG_SIZE) {
    eventLog.shift(); // remove oldest
  }
}

/**
 * Check if an IP is currently blacklisted.
 */
function isBlacklisted(ip) {
  return blacklist.has(ip);
}

/**
 * Manually unblock an IP (admin action).
 */
function unblockIP(ip) {
  if (blacklist.has(ip)) {
    blacklist.delete(ip);
    return { success: true, message: `IP ${ip} removed from blacklist.` };
  }
  return { success: false, message: `IP ${ip} was not in the blacklist.` };
}

/**
 * Return the full blacklist as an array (for dashboard display).
 */
function getBlacklist() {
  const result = [];
  blacklist.forEach((info, ip) => {
    result.push({ ip, ...info });
  });
  return result;
}

/**
 * Return recent log entries.
 * @param {number} limit - max entries to return
 */
function getLogs(limit = 50) {
  return eventLog.slice(-limit).reverse(); // newest first
}

/**
 * Return stats for the dashboard.
 */
function getStats() {
  const totalEvents  = eventLog.length;
  const attackEvents = eventLog.filter(e => e.action === "BLOCKED" ||
                                            e.action === "BLOCKED_PREEMPTIVE").length;
  const normalEvents = eventLog.filter(e => e.action === "ALLOWED").length;

  return {
    totalEvents,
    attackEvents,
    normalEvents,
    blockedIPCount: blacklist.size
  };
}

module.exports = {
  applyRules,
  isBlacklisted,
  unblockIP,
  getBlacklist,
  getLogs,
  getStats
};
