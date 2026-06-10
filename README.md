# 🛡️ XAEGIS
### AI-Powered Adaptive API Security Gateway & Threat Analytics Platform

XAEGIS is a self-contained, laptop-runnable cybersecurity demonstration platform. It places an
**AI security gateway** in front of a small demo backend, then lets you launch **real attacks**
from a professional **Security Operations Center (SOC) dashboard** and watch the system detect,
classify, explain (via **SHAP**) and mitigate them in real time.

> Final Year Engineering Project · Network Programming · Cybersecurity · Machine Learning ·
> Explainable AI · Data Visualization · Backend Development

---

## ✨ What it does

- Every API request passes through a **security gateway** — nothing bypasses analysis.
- A **13-feature extraction engine** turns each request into a behavioural fingerprint.
- An **unsupervised ML ensemble** (Isolation Forest + Local Outlier Factor + One-Class SVM)
  trained only on *normal* traffic scores each request `0–100`.
- A **threat classifier** names the attack (SQLi, XSS, enumeration, credential stuffing,
  scraping, bot, DDoS, mixed, unknown).
- **SHAP** explains *why* a request was flagged, with bar + waterfall charts and a
  human-readable narrative.
- A **mitigation engine** automatically Allows / Monitors / Throttles / Blocks, escalating
  repeat offenders to permanent blocks.
- The **SOC dashboard** shows KPIs, a live event feed, a 3D anomaly cluster, explainability and
  a searchable forensic log — plus an embedded panel to generate *legitimate* traffic for
  comparison.

---

## 🚀 Quick start

```bash
# 1. Create a virtual environment and install dependencies
python3 -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# 2. Launch everything (trains models on first run, then starts API + dashboard)
python run.py
```

Then open the SOC console at **http://localhost:8501**.
The protected API runs at **http://localhost:8000** (interactive docs at `/docs`).

Press **Ctrl+C** in the terminal to stop both processes.

### Other run modes
```bash
python run.py --train     # force-retrain the ML models, then launch
python run.py --api       # API gateway only
python run.py --dash      # dashboard only
python scripts/train_models.py        # (re)train + print calibration report
./scripts/run_tests.sh                # run the test suite (22 tests)
```

---

## 🧭 The 60-second demo (for the viva)

1. Open the dashboard. Click **🟢 Simulate Normal User** a few times → threat scores stay green
   (Normal, ~10–20), action `ALLOW`.
2. Click **💉 Launch SQL Injection** → scores spike to ~95+, classified **SQL Injection**,
   action `TEMP_BLOCK`.
3. Open the **🧠 Explainability (SHAP)** tab → select the flagged request → see the SHAP bar &
   waterfall charts and the plain-English explanation, plus the per-model ensemble breakdown.
4. Click **🧬 XSS**, **📂 Directory Enumeration**, **🔑 Credential Stuffing** → watch each get
   detected and named.
5. Click **🤖 Bot Swarm** and **🌊 DDoS Burst** → open the **🧊 3D Threat Space** tab to see
   malicious requests cluster (red) away from normal traffic (green).
6. Click **💥 Mixed Attack Campaign** → multiple detections fire simultaneously.
7. Open **🗂️ Forensic Logs** → search/filter the full audit trail with model scores and
   colour-coded mitigation actions.
8. Use the **🧪 User Interaction** tab to log in / browse / search / submit feedback and confirm
   legitimate traffic flows through untouched.

---

## 🏛️ Architecture

```
        ┌─────────────────────────────────────────────────────────┐
        │                    SOC DASHBOARD (Streamlit)             │
        │  KPIs · Attack Control · 3D Cluster · SHAP · Forensics   │
        └───────────────▲───────────────────────────┬─────────────┘
                        │ reads analytics            │ fires REAL HTTP attacks
                 (SQLite)│                           │ + legitimate traffic
                        │                           ▼
        ┌───────────────┴───────────────────────────────────────────┐
        │                 API SERVER  (FastAPI, one process)         │
        │                                                            │
        │   ┌──────────────── Security Gateway Middleware ────────┐  │
        │   │  Feature Extraction → ML Ensemble → Threat Scoring  │  │
        │   │  → Classification → SHAP → Mitigation → Persist     │  │
        │   └─────────────────────────────┬───────────────────────┘  │
        │            ALLOW / MONITOR        │  THROTTLE / BLOCK        │
        │                 ▼                 ▼ (429 / 403, short-circuit)│
        │        ┌──────────────────┐                                 │
        │        │  Demo Backend    │  auth · products · search ·     │
        │        │  (protected)     │  feedback · admin · honeypots   │
        │        └──────────────────┘                                 │
        └────────────────────────────────────────────────────────────┘
```

**Data flow per request:** `User Action → Protected API → Security Gateway → Feature Extraction
→ ML Detection → Threat Scoring → Classification → SHAP → Mitigation → SOC Dashboard`.

Both the demo backend and the gateway live in **one FastAPI process**: the gateway is implemented
as middleware that wraps the backend routes, so *every* request is analyzed before any handler
runs. This keeps the whole system to **two processes** (API + dashboard) — ideal for a laptop.

---

## 📁 Project structure

```
NPSLabEL/
├── run.py                     # launcher: trains models, starts API + dashboard
├── config.py                  # all tunable parameters (features, bands, thresholds)
├── requirements.txt
├── pytest.ini
├── scripts/
│   ├── train_models.py        # train + persist the ML ensemble
│   └── run_tests.sh           # isolated test runner
├── tests/                     # 22 pytest tests
├── models/                    # generated: xaegis_models.pkl
├── data/                      # generated: xaegis.db (SQLite)
└── xaegis/
    ├── backend/               # demo backend: data, JWT auth, routes (+ honeypots)
    ├── gateway/               # FastAPI app + security middleware (the core)
    ├── features/              # 13-feature extraction engine + rolling client state
    ├── ml/                    # baseline generator, detection ensemble, calibration
    ├── explain/               # SHAP engine (+ deterministic fallback)
    ├── classify/              # signature + behavioural threat classifier
    ├── mitigation/            # score → action policy + repeat-offender escalation
    ├── storage/               # SQLite persistence (events, clients)
    ├── simulation/            # attack framework (real HTTP traffic generators)
    ├── dashboard/             # Streamlit SOC console + dark theme
    └── common/                # shared dataclasses
```

---

## 🔬 Design details

### 1. Feature Extraction Engine (13 features)
Maintained as rolling per-client state in memory:

| # | Feature | Meaning |
|---|---------|---------|
| 1 | Inter-arrival time | seconds since the client's previous request |
| 2 | Payload size | request body bytes |
| 3 | Payload entropy | Shannon entropy of the body |
| 4 | Request/response ratio | request bytes ÷ rolling response size |
| 5 | Traversal velocity | unique endpoints per second of session |
| 6 | Unique endpoint count | distinct endpoints in the session |
| 7 | Burst density | requests in the last 2 s |
| 8 | Session duration | seconds since session start |
| 9 | Session request count | requests in the session |
| 10 | Auth failure ratio | failed logins ÷ login attempts |
| 11 | User-Agent consistency | 1.0 stable UA → lower as UA churns |
| 12 | Endpoint sensitivity | 0 (public) … 1 (honeypot) |
| 13 | Rolling frequency | requests/second over a 10 s window |

### 2. ML Detection Engine
Three unsupervised models are trained on a synthetic **normal-traffic baseline** (2,500 samples
that model human browsing, including empty-body GETs). Each model's raw decision function is
**calibrated against the baseline distribution** (p50/p95) and mapped onto `0–100`, then blended:

```
ensemble = 0.40·IsolationForest + 0.30·LOF + 0.30·OneClassSVM
```

Confidence reflects model agreement + decisiveness. A healthy baseline scores a mean of ~7 — so
normal traffic sits comfortably in the green band while attacks stand out.

### 3. Threat Scoring
The final score blends ML anomaly with signature severity so a request that is *both* anomalous
and signature-positive scores highest:

```
threat = min(100, max(anomaly, severity) + 0.15·min(anomaly, severity))
```

| Score | Risk level | Mitigation |
|-------|-----------|-----------|
| 0–20  | Normal     | ALLOW |
| 21–40 | Low Risk   | MONITOR |
| 41–60 | Suspicious | THROTTLE (429) |
| 61–80 | High Risk  | AGGRESSIVE_THROTTLE (429) |
| 81–100| Critical   | TEMP_BLOCK (403) |

Repeat offenders accumulate strikes and escalate to **PERMANENT_BLOCK**.

### 4. Explainable AI (SHAP)
For any request above the suspicious threshold, a SHAP `KernelExplainer` attributes the anomaly
score across the 13 features (throttled per attack-type to keep the request path fast). If SHAP
is unavailable it falls back to a deterministic standardized-deviation attribution, so the demo
**never breaks**. Output: signed contributions, contribution percentages, a feature ranking, and
a human-readable narrative — rendered as bar + waterfall charts in the dashboard.

### 5. Database schema (SQLite, WAL mode)
- **events** — full forensic record per request: timestamp, client, endpoint, attack type,
  threat/anomaly/confidence scores, per-model scores, mitigation action + reason, response code,
  risk level, the feature vector (JSON), the SHAP explanation (JSON) and a payload snippet.
- **clients** — per-client first/last seen, request count, strike count and block status
  (active / temp_blocked / permanent) for repeat-offender mitigation.

### 6. API specification (demo backend)
| Method | Path | Purpose |
|--------|------|---------|
| POST | `/auth/login` | JWT login (`analyst/soc2024`, `admin/admin123`, `guest/guest`) |
| GET  | `/auth/profile` | profile (requires Bearer token) |
| GET  | `/products` · `/products/{id}` | catalog |
| POST | `/search` | product search |
| POST | `/feedback` | submit feedback |
| GET  | `/admin/users` · `/admin/reports` | admin-only (JWT role) |
| GET  | `/admin/debug` · `/internal/config` · `/internal/secrets` · `/debug/console` | **honeypots** |

Honeypots return tempting decoy data but are never touched by legitimate users — hitting them
spikes the threat score and triggers blocking.

---

## 🧪 Testing

```bash
./scripts/run_tests.sh         # 22 tests across features, detector, classifier, mitigation, gateway
```

The suite validates feature extraction, ensemble calibration (normal low / anomalies high),
signature classification, the mitigation policy (including escalation to permanent block), and
end-to-end gateway behaviour via FastAPI's `TestClient`.

> **Note:** if your shell has ROS 2 (or similar) sourced, its global pytest plugins can break
> collection. `scripts/run_tests.sh` clears `PYTHONPATH` and disables plugin autoload to avoid
> this. (Plain `pytest` also works in a clean shell.)

---

## ⚙️ Configuration
All thresholds, feature definitions, risk bands, mitigation policy, endpoint sensitivities and
ports live in **`config.py`** — tweak there, no code changes needed. Ports and the JWT secret can
also be overridden via environment variables (`XAEGIS_API_PORT`, `XAEGIS_DASH_PORT`,
`XAEGIS_JWT_SECRET`, …).

---

## 🧰 Tech stack
FastAPI · Uvicorn · scikit-learn · NumPy · Pandas · SHAP · Streamlit · Plotly · SQLite · PyJWT ·
pytest. No Docker, Kubernetes, cloud, CI/CD or microservices — it runs entirely on a student's
laptop with plain Python commands.
