# 🛡️ AI-Driven Real-Time Cybersecurity System
### AI-Powered Threat Detection, Analysis & Automated Response

---

## 📁 Project Structure

```
cybersecurity-ai/
│
├── ml_model.py        ← [ML Module]         Train Random Forest model
├── predict.py         ← [ML Module]         Real-time predictions via stdin/stdout
├── genai.js           ← [GenAI Module]      Generate intelligent alert messages
├── rules.js           ← [Response Module]   Block/allow IPs, rule engine, event log
├── server.js          ← [AIP Module]        Express backend + REST API
├── dashboard.html     ← [Bonus Frontend]    Real-time threat dashboard UI
├── package.json       ← Node dependencies
└── README.md          ← This file
```

---

## 🔧 Setup & Run Instructions

### Prerequisites
- Python 3.8+ with: `numpy`, `scikit-learn`
- Node.js 16+ with npm

### Step 1 — Install Python dependencies
```bash
pip install numpy scikit-learn
```

### Step 2 — Train the ML model
```bash
python ml_model.py
```
This generates `model.pkl` in the same folder.

### Step 3 — Install Node.js dependencies
```bash
npm install
```

### Step 4 — Start the server
```bash
node server.js
# or: npm start
```

### Step 5 — Open the dashboard
```
http://localhost:3000
```

---

## 🌐 API Reference

### POST `/detect`
Analyse a network request for threats.

**Request body:**
```json
{
  "ip":             "192.168.1.55",
  "login_attempts": 12,
  "request_rate":   75,
  "ip_type":        1
}
```
- `ip_type`: `0` = known/trusted IP, `1` = unknown/suspicious IP

**Response (attack):**
```json
{
  "ip": "192.168.1.55",
  "prediction": {
    "label":       "ATTACK",
    "confidence":  97.5,
    "prob_normal": 2.5,
    "prob_attack": 97.5
  },
  "alert": {
    "type":       "ATTACK",
    "severity":   "CRITICAL",
    "threatType": "Brute-Force Login Attack",
    "message":    "🚨 [CRITICAL] Brute-Force Login Attack detected from IP 192.168.1.55..."
  },
  "action": {
    "action":    "BLOCKED",
    "ip":        "192.168.1.55",
    "severity":  "CRITICAL",
    "timestamp": "2025-01-01T10:30:00.000Z"
  }
}
```

### GET `/blacklist`
Returns all currently blocked IPs.

### POST `/unblock`
Remove an IP from the blacklist.
```json
{ "ip": "192.168.1.55" }
```

### GET `/logs?limit=50`
Returns recent security events (newest first).

### GET `/stats`
Returns dashboard statistics.

---

## 🧠 System Architecture & Workflow

```
User/Attacker
     │
     ▼
POST /detect (IP + login_attempts + request_rate + ip_type)
     │
     ├─ Pre-check: Is IP already blacklisted? ──► 403 BLOCKED
     │
     ▼
predict.py (Python ML)
     │  Random Forest Classifier
     │  Input: [login_attempts, request_rate, ip_type]
     │  Output: prediction (0/1) + confidence %
     │
     ▼
genai.js (Generative AI)
     │  Classify threat type (Brute-Force, DDoS, Bot, etc.)
     │  Generate human-readable alert message
     │
     ▼
rules.js (Automated Response)
     │
     ├─ IF prediction = ATTACK → Block IP + Log event + Console alert
     └─ IF prediction = NORMAL → Allow + Log event
     │
     ▼
Response sent to client (JSON with full details)
Dashboard auto-refreshes every 5 seconds
```

---

## 📊 ML Model Details

| Property       | Value                            |
|---------------|----------------------------------|
| Algorithm     | Random Forest Classifier         |
| n_estimators  | 100 decision trees               |
| Features      | login_attempts, request_rate, ip_type |
| Labels        | 0 = Normal, 1 = Attack           |
| Dataset       | 1000 synthetic samples           |
| Expected Acc  | ~99% (on synthetic data)         |

---

## 🤖 GenAI Alert Types

| Condition                          | Threat Classified As         |
|-----------------------------------|------------------------------|
| High login_attempts + unknown IP  | Brute-Force Login Attack     |
| request_rate ≥ 50                 | DDoS / Rate-Flood Attack     |
| Unknown IP + request_rate ≥ 20    | Suspicious Automated Bot     |
| Unknown IP only                   | Unknown IP Activity          |

---

## 🧪 Quick Test (without dashboard)

```bash
# Normal traffic
curl -X POST http://localhost:3000/detect \
  -H "Content-Type: application/json" \
  -d '{"ip":"10.0.0.1","login_attempts":2,"request_rate":3,"ip_type":0}'

# Attack traffic
curl -X POST http://localhost:3000/detect \
  -H "Content-Type: application/json" \
  -d '{"ip":"203.0.113.42","login_attempts":15,"request_rate":80,"ip_type":1}'

# View blacklist
curl http://localhost:3000/blacklist

# View logs
curl http://localhost:3000/logs
```

---

## 📚 Subject Mapping

| Module               | Subject                        | File(s)              |
|---------------------|--------------------------------|----------------------|
| ML Module           | Machine Learning               | ml_model.py, predict.py |
| GenAI Module        | Generative AI                  | genai.js             |
| Backend API         | Advanced Internet Programming  | server.js            |
| Response Engine     | Automated Response / Systems   | rules.js             |
| Integration         | Technical Training             | server.js (pipeline) |
| Frontend Dashboard  | Bonus / Web Dev                | dashboard.html       |

---

*Project by: BCA Semester 2 — AI & Cybersecurity Integration Project*
