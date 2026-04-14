"""
=============================================================
  AI-DRIVEN CYBERSECURITY SYSTEM — PREDICTION MODULE
  File: predict.py
  Subject: Machine Learning (Real-Time Inference)
=============================================================

PURPOSE:
  - Load the saved Random Forest model (model.pkl)
  - Accept incoming network-request data as JSON via stdin
  - Return a prediction: 0 (Normal) or 1 (Attack)

USAGE (from Node.js child_process or command line):
  echo '{"login_attempts":10,"request_rate":50,"ip_type":1}' | python predict.py
"""

import sys
import json
import pickle
import numpy as np

# ── Load model ────────────────────────────────────────────────────────────────
# The model is loaded ONCE when this script starts.
# In production you'd keep this process alive (a microservice).
try:
    with open("model.pkl", "rb") as f:
        model = pickle.load(f)
except FileNotFoundError:
    # Return an error JSON so Node.js can handle it gracefully
    print(json.dumps({"error": "model.pkl not found. Run ml_model.py first."}))
    sys.exit(1)

# ── Read input from stdin ─────────────────────────────────────────────────────
# Node.js sends one JSON line through child_process stdin.
raw = sys.stdin.read().strip()

try:
    data = json.loads(raw)
except json.JSONDecodeError:
    print(json.dumps({"error": "Invalid JSON input."}))
    sys.exit(1)

# ── Extract features in the SAME ORDER used during training ──────────────────
# Order: [login_attempts, request_rate, ip_type]
try:
    features = np.array([[
        float(data["login_attempts"]),
        float(data["request_rate"]),
        float(data["ip_type"])          # 0 = known IP, 1 = unknown/suspicious IP
    ]])
except KeyError as e:
    print(json.dumps({"error": f"Missing field: {e}"}))
    sys.exit(1)

# ── Run prediction ────────────────────────────────────────────────────────────
prediction   = int(model.predict(features)[0])          # 0 or 1
probabilities = model.predict_proba(features)[0]        # [P(normal), P(attack)]
confidence   = float(max(probabilities)) * 100          # highest confidence %

# ── Build result dict ─────────────────────────────────────────────────────────
result = {
    "prediction":  prediction,                           # 0 = Normal, 1 = Attack
    "label":       "ATTACK" if prediction == 1 else "NORMAL",
    "confidence":  round(confidence, 2),                 # e.g. 94.5
    "prob_normal": round(float(probabilities[0]) * 100, 2),
    "prob_attack": round(float(probabilities[1]) * 100, 2),
    # Echo back the input so the caller can log it easily
    "input": {
        "login_attempts": data["login_attempts"],
        "request_rate":   data["request_rate"],
        "ip_type":        data["ip_type"]
    }
}

# ── Print result as JSON (Node.js reads this from stdout) ─────────────────────
print(json.dumps(result))
