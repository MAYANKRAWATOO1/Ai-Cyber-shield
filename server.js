/**
 * =============================================================
 *  AI-DRIVEN CYBERSECURITY SYSTEM — BACKEND SERVER
 *  File: server.js
 *  Subject: Advanced Internet Programming (Node.js + Express)
 * =============================================================
 *
 * PURPOSE:
 *   - Expose REST API endpoints for the cybersecurity system
 *   - Call predict.py (Python ML model) via child_process
 *   - Integrate GenAI alert generation + automated response rules
 *   - Serve the frontend dashboard (dashboard.html)
 *
 * API ENDPOINTS:
 *   POST /detect         → Main endpoint: analyse a network request
 *   GET  /blacklist      → View all blocked IPs
 *   POST /unblock        → Manually unblock an IP
 *   GET  /logs           → View recent security events
 *   GET  /stats          → Dashboard statistics
 *   GET  /               → Serve the frontend HTML dashboard
 *
 * HOW TO RUN:
 *   1. npm install express
 *   2. python ml_model.py       (generate model.pkl first)
 *   3. node server.js
 *   4. Open http://localhost:3000 in your browser
 */

const express      = require("express");
const path         = require("path");
const { execFile, spawn } = require("child_process"); // to call Python

// Import our custom modules
const { generateAlert } = require("./genai");
const { applyRules, isBlacklisted, unblockIP, getBlacklist,
        getLogs, getStats }  = require("./rules");

const app  = express();
const PORT = process.env.PORT || 3000;

// ── Middleware ────────────────────────────────────────────────────────────────
app.use(express.json());                            // parse JSON request bodies
app.use(express.static(path.join(__dirname)));      // serve static files (HTML/CSS/JS)

// ── HELPER: Call predict.py ───────────────────────────────────────────────────
/**
 * Spawns a Python process, sends data via stdin, reads result from stdout.
 * Returns a Promise that resolves with the parsed prediction object.
 *
 * WORKFLOW:
 *   Node.js  →  stdin JSON  →  predict.py  →  stdout JSON  →  Node.js
 */
function runMLModel(inputData) {
  return new Promise((resolve, reject) => {

    // Spawn Python interpreter; 'python3' or 'python' depending on OS
    const pythonCmd = process.platform === "win32" ? "python" : "python3";
    const child = spawn(pythonCmd, ["predict.py"]);

    let stdout = "";
    let stderr = "";

    // Collect data from Python stdout
    child.stdout.on("data", chunk => { stdout += chunk; });
    child.stderr.on("data", chunk => { stderr += chunk; });

    // Resolve/reject when process exits
    child.on("close", code => {
      if (code !== 0 && !stdout) {
        console.error("[Python STDERR]", stderr);
        return reject(new Error("Python process failed: " + stderr));
      }
      try {
        const result = JSON.parse(stdout.trim());
        if (result.error) return reject(new Error(result.error));
        resolve(result);
      } catch (e) {
        reject(new Error("Failed to parse Python output: " + stdout));
      }
    });

    // Send input data to predict.py via stdin
    child.stdin.write(JSON.stringify(inputData));
    child.stdin.end();
  });
}

// ═════════════════════════════════════════════════════════════════════════════
//  ENDPOINT 1: POST /detect
//  THE MAIN PIPELINE — Data → ML → GenAI → Rules → Response
// ═════════════════════════════════════════════════════════════════════════════
app.post("/detect", async (req, res) => {
  /**
   * Expected request body:
   * {
   *   "ip":             "192.168.1.55",   (string)
   *   "login_attempts": 12,               (number)
   *   "request_rate":   75,               (number)
   *   "ip_type":        1                 (0=known, 1=unknown)
   * }
   */

  const { ip, login_attempts, request_rate, ip_type } = req.body;

  // ── Validate required fields ──────────────────────────────────────────────
  if (login_attempts === undefined || request_rate === undefined || ip_type === undefined) {
    return res.status(400).json({
      error: "Missing fields. Required: login_attempts, request_rate, ip_type"
    });
  }

  const sourceIP = ip || req.ip || "Unknown";

  // ── STEP 0: Pre-check — is IP already blacklisted? ────────────────────────
  if (isBlacklisted(sourceIP)) {
    return res.status(403).json({
      status:  "BLOCKED",
      ip:      sourceIP,
      message: `IP ${sourceIP} is already blacklisted. Request rejected.`
    });
  }

  try {
    // ── STEP 1: Send to ML Model ─────────────────────────────────────────────
    console.log(`[→] Analysing request from ${sourceIP}...`);
    const mlInput = { login_attempts, request_rate, ip_type };
    const predictionResult = await runMLModel(mlInput);
    console.log(`[ML] Result: ${predictionResult.label} (${predictionResult.confidence}%)`);

    // ── STEP 2: Generative AI — Create alert message ─────────────────────────
    const alertObj = generateAlert(predictionResult, sourceIP);
    console.log(`[AI] Alert: ${alertObj.message}`);

    // ── STEP 3: Automated Response — Block or Allow ──────────────────────────
    const actionResult = applyRules(sourceIP, predictionResult, alertObj);

    // ── STEP 4: Send full response back to client ────────────────────────────
    const statusCode = actionResult.action === "BLOCKED" ? 403 : 200;

    return res.status(statusCode).json({
      ip:         sourceIP,
      prediction: predictionResult,
      alert:      alertObj,
      action:     actionResult
    });

  } catch (err) {
    console.error("[ERROR]", err.message);
    return res.status(500).json({ error: err.message });
  }
});

// ═════════════════════════════════════════════════════════════════════════════
//  ENDPOINT 2: GET /blacklist
// ═════════════════════════════════════════════════════════════════════════════
app.get("/blacklist", (req, res) => {
  res.json({
    count:     getBlacklist().length,
    blacklist: getBlacklist()
  });
});

// ═════════════════════════════════════════════════════════════════════════════
//  ENDPOINT 3: POST /unblock
// ═════════════════════════════════════════════════════════════════════════════
app.post("/unblock", (req, res) => {
  const { ip } = req.body;
  if (!ip) return res.status(400).json({ error: "IP required." });
  res.json(unblockIP(ip));
});

// ═════════════════════════════════════════════════════════════════════════════
//  ENDPOINT 4: GET /logs
// ═════════════════════════════════════════════════════════════════════════════
app.get("/logs", (req, res) => {
  const limit = parseInt(req.query.limit) || 50;
  res.json({ logs: getLogs(limit) });
});

// ═════════════════════════════════════════════════════════════════════════════
//  ENDPOINT 5: GET /stats
// ═════════════════════════════════════════════════════════════════════════════
app.get("/stats", (req, res) => {
  res.json(getStats());
});

// ═════════════════════════════════════════════════════════════════════════════
//  ENDPOINT 6: GET / — Serve the dashboard
// ═════════════════════════════════════════════════════════════════════════════
app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "dashboard.html"));
});

// ── Start server ──────────────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log("\n" + "═".repeat(55));
  console.log("  🛡️  AI-DRIVEN CYBERSECURITY SYSTEM");
  console.log("  Server running at http://localhost:" + PORT);
  console.log("═".repeat(55));
  console.log("  Endpoints:");
  console.log("  POST /detect    → Analyse a request");
  console.log("  GET  /blacklist → View blocked IPs");
  console.log("  POST /unblock   → Remove IP from blacklist");
  console.log("  GET  /logs      → View event log");
  console.log("  GET  /stats     → Dashboard stats");
  console.log("═".repeat(55) + "\n");
});
