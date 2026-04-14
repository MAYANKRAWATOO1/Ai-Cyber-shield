"""
=============================================================
  AI-DRIVEN CYBERSECURITY SYSTEM — ML MODULE
  File: ml_model.py
  Subject: Machine Learning
  Algorithm: Random Forest Classifier
=============================================================

PURPOSE:
  - Generate a synthetic network intrusion dataset
  - Train a Random Forest model on it
  - Save the trained model to disk as 'model.pkl'

HOW IT WORKS:
  Each network request has 3 features:
    1. login_attempts  → how many times login was tried
    2. request_rate    → how many requests/second from this IP
    3. ip_type         → 0 = known/trusted, 1 = unknown/suspicious

  Label:
    0 = Normal traffic
    1 = Attack / suspicious activity
"""

import numpy as np
import pickle
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score

# ── STEP 1: Create a synthetic dataset ───────────────────────────────────────
# In a real project, you'd load a CSV like UNSW-NB15 or KDD Cup.
# Here we generate labelled examples that mimic attack vs normal patterns.

np.random.seed(42)   # for reproducible results

NUM_SAMPLES = 1000

# Normal traffic: low login attempts, moderate request rate, known IPs
normal_login    = np.random.randint(1, 4,   size=NUM_SAMPLES // 2)
normal_rate     = np.random.uniform(0.5, 5, size=NUM_SAMPLES // 2)
normal_ip_type  = np.zeros(NUM_SAMPLES // 2)                         # known IPs
normal_labels   = np.zeros(NUM_SAMPLES // 2)                         # label = 0

# Attack traffic: high login attempts, very high request rate, unknown IPs
attack_login    = np.random.randint(5, 20,   size=NUM_SAMPLES // 2)
attack_rate     = np.random.uniform(15, 100, size=NUM_SAMPLES // 2)
attack_ip_type  = np.ones(NUM_SAMPLES // 2)                          # unknown IPs
attack_labels   = np.ones(NUM_SAMPLES // 2)                          # label = 1

# Combine normal + attack data
login_attempts = np.concatenate([normal_login,   attack_login])
request_rate   = np.concatenate([normal_rate,    attack_rate])
ip_type        = np.concatenate([normal_ip_type, attack_ip_type])
labels         = np.concatenate([normal_labels,  attack_labels])

# Stack into a feature matrix  [n_samples × 3 features]
X = np.column_stack([login_attempts, request_rate, ip_type])
y = labels

print(f"[+] Dataset created: {len(X)} samples")
print(f"    Normal samples : {int((y == 0).sum())}")
print(f"    Attack samples : {int((y == 1).sum())}")

# ── STEP 2: Split into train / test sets ─────────────────────────────────────
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42
)

# ── STEP 3: Train the Random Forest model ────────────────────────────────────
# n_estimators = number of decision trees in the forest
# More trees → more accurate but slower; 100 is a good starting point.

model = RandomForestClassifier(n_estimators=100, random_state=42)
model.fit(X_train, y_train)
print("\n[+] Model training complete.")

# ── STEP 4: Evaluate on test data ────────────────────────────────────────────
y_pred = model.predict(X_test)
acc = accuracy_score(y_test, y_pred)

print(f"\n[+] Test Accuracy : {acc * 100:.2f}%")
print("\n[+] Classification Report:")
print(classification_report(y_test, y_pred, target_names=["Normal", "Attack"]))

# ── STEP 5: Save the trained model ───────────────────────────────────────────
MODEL_PATH = "model.pkl"
with open(MODEL_PATH, "wb") as f:
    pickle.dump(model, f)

print(f"[+] Model saved → {MODEL_PATH}")
print("[+] Run predict.py to make real-time predictions.")
