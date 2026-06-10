"""Central configuration for the XAEGIS platform.

All tunable parameters live here so the system can be reasoned about and demoed
without hunting through the codebase.
"""
from __future__ import annotations

import os
from pathlib import Path

# --------------------------------------------------------------------------- #
# Paths
# --------------------------------------------------------------------------- #
ROOT_DIR = Path(__file__).resolve().parent
DATA_DIR = ROOT_DIR / "data"
MODELS_DIR = ROOT_DIR / "models"
DB_PATH = DATA_DIR / "xaegis.db"

DATA_DIR.mkdir(exist_ok=True)
MODELS_DIR.mkdir(exist_ok=True)

# --------------------------------------------------------------------------- #
# Network
# --------------------------------------------------------------------------- #
API_HOST = os.getenv("XAEGIS_API_HOST", "127.0.0.1")
API_PORT = int(os.getenv("XAEGIS_API_PORT", "8000"))
API_BASE_URL = f"http://{API_HOST}:{API_PORT}"

DASHBOARD_PORT = int(os.getenv("XAEGIS_DASH_PORT", "8501"))

# --------------------------------------------------------------------------- #
# Authentication (JWT)
# --------------------------------------------------------------------------- #
JWT_SECRET = os.getenv("XAEGIS_JWT_SECRET", "xaegis-demo-secret-key-change-me")
JWT_ALGORITHM = "HS256"
JWT_EXPIRY_MINUTES = 60

# --------------------------------------------------------------------------- #
# Feature extraction
# --------------------------------------------------------------------------- #
# Ordered list of the 13 features the ML engine consumes. Order is contractual:
# the scaler, the models and the SHAP engine all rely on this exact ordering.
FEATURE_NAMES = [
    "inter_arrival_time",        # seconds since this client's previous request
    "payload_size",              # request body size in bytes
    "payload_entropy",           # shannon entropy of the request body
    "req_resp_ratio",            # request bytes / response bytes (rolling)
    "traversal_velocity",        # unique endpoints touched per second
    "unique_endpoint_count",     # distinct endpoints in the session
    "burst_density",             # requests in the last BURST_WINDOW seconds
    "session_duration",          # seconds since the session started
    "session_request_count",     # total requests in the session
    "auth_failure_ratio",        # failed logins / login attempts
    "user_agent_consistency",    # 1.0 stable UA -> 0.0 churning UA
    "endpoint_sensitivity",      # 0..1 sensitivity of the targeted endpoint
    "rolling_frequency",         # requests per second over ROLLING_WINDOW
]

FEATURE_LABELS = {
    "inter_arrival_time": "Inter-arrival Time",
    "payload_size": "Payload Size",
    "payload_entropy": "Payload Entropy",
    "req_resp_ratio": "Request/Response Ratio",
    "traversal_velocity": "Endpoint Traversal Velocity",
    "unique_endpoint_count": "Unique Endpoint Count",
    "burst_density": "Request Burst Density",
    "session_duration": "Session Duration",
    "session_request_count": "Session Request Count",
    "auth_failure_ratio": "Auth Failure Ratio",
    "user_agent_consistency": "User-Agent Consistency",
    "endpoint_sensitivity": "Endpoint Sensitivity",
    "rolling_frequency": "Rolling Request Frequency",
}

# Rolling-window sizes used by the feature extractor.
BURST_WINDOW = 2.0       # seconds
ROLLING_WINDOW = 10.0    # seconds
SESSION_TIMEOUT = 120.0  # seconds of inactivity before a new session starts
HISTORY_MAXLEN = 200     # per-client request history retained in memory

# --------------------------------------------------------------------------- #
# Endpoint sensitivity map (0 = public, 1 = honeypot / never-legitimate)
# --------------------------------------------------------------------------- #
ENDPOINT_SENSITIVITY = {
    "/health": 0.05,
    "/products": 0.10,
    "/products/{id}": 0.10,
    "/search": 0.25,
    "/feedback": 0.30,
    "/auth/login": 0.55,
    "/auth/profile": 0.45,
    "/admin/users": 0.80,
    "/admin/reports": 0.80,
    # Honeypots: legitimate traffic must never touch these.
    "/admin/debug": 1.0,
    "/internal/config": 1.0,
    "/internal/secrets": 1.0,
    "/debug/console": 1.0,
}
DEFAULT_SENSITIVITY = 0.60  # unknown path -> likely enumeration
HONEYPOT_PATHS = {"/admin/debug", "/internal/config", "/internal/secrets", "/debug/console"}

# --------------------------------------------------------------------------- #
# ML / scoring
# --------------------------------------------------------------------------- #
BASELINE_SAMPLES = 2500
ENSEMBLE_WEIGHTS = {"isolation_forest": 0.4, "lof": 0.3, "one_class_svm": 0.3}

# Risk bands (inclusive lower bound, exclusive upper) -> label
RISK_BANDS = [
    (0, 21, "Normal"),
    (21, 41, "Low Risk"),
    (41, 61, "Suspicious"),
    (61, 81, "High Risk"),
    (81, 101, "Critical"),
]

# A request is "interesting" enough to compute SHAP / store full explanation.
SHAP_THRESHOLD = 41

# --------------------------------------------------------------------------- #
# Mitigation thresholds (threat score -> action)
# --------------------------------------------------------------------------- #
MITIGATION_BANDS = [
    (0, 21, "ALLOW"),
    (21, 41, "MONITOR"),
    (41, 61, "THROTTLE"),
    (61, 81, "AGGRESSIVE_THROTTLE"),
    (81, 101, "TEMP_BLOCK"),
]
# A client that accumulates this many high-risk hits gets permanently blocked.
PERMABLOCK_STRIKES = 8
TEMP_BLOCK_SECONDS = 30
THROTTLE_DELAY = 0.0  # demo: we signal throttling via 429, no real sleep on server


def risk_level(score: float) -> str:
    for lo, hi, label in RISK_BANDS:
        if lo <= score < hi:
            return label
    return "Critical"
