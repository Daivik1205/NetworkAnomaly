"""Synthetic baseline (normal) traffic generator.

The unsupervised detectors are trained purely on what *normal* behaviour looks
like. We model a human browsing a small API: slow, low-entropy, low-sensitivity,
stable user-agent. Generating this synthetically keeps the project self-contained
and reproducible while still producing realistic decision boundaries.
"""
from __future__ import annotations

import numpy as np

import config


def generate_baseline(n: int = config.BASELINE_SAMPLES, seed: int = 42) -> np.ndarray:
    """Return an (n, 13) array of normal-traffic feature vectors."""
    rng = np.random.default_rng(seed)

    # Human pacing: a few seconds between clicks (exponential), capped.
    inter_arrival = np.clip(rng.exponential(2.5, n), 0.2, 30.0)

    # Roughly half of real browsing is GET requests with an empty body. Those
    # have zero payload size / entropy / ratio, so the baseline MUST contain them
    # or every GET looks anomalous. The rest are small POST payloads.
    is_get = rng.random(n) < 0.55

    payload_size = np.where(is_get, 0.0, np.clip(rng.gamma(2.0, 30.0, n), 1, 400))

    # Natural-language / small-json entropy for POSTs, 0 for empty GETs.
    payload_entropy = np.where(is_get, 0.0, np.clip(rng.normal(3.6, 0.8, n), 1.0, 6.0))

    # Responses are usually larger than requests -> small ratio; 0 for GETs.
    req_resp_ratio = np.where(is_get, 0.0, np.clip(rng.gamma(1.5, 0.12, n), 0.0, 1.2))

    # A human visits a handful of endpoints slowly.
    traversal_velocity = np.clip(rng.gamma(1.2, 0.04, n), 0.0, 0.4)

    unique_endpoints = np.clip(np.round(rng.gamma(2.0, 1.4, n)), 1, 8)

    # Low burstiness.
    burst_density = np.clip(np.round(rng.gamma(1.3, 0.9, n)), 1, 5)

    session_duration = np.clip(rng.gamma(2.5, 25.0, n), 1.0, 600.0)

    session_request_count = np.clip(np.round(rng.gamma(2.5, 5.0, n)), 1, 60)

    # Almost always zero auth failures, rare small ratios.
    auth_failure_ratio = np.where(
        rng.random(n) < 0.08, np.clip(rng.beta(1.2, 8.0, n), 0, 0.5), 0.0
    )

    # Stable user agent.
    ua_consistency = np.clip(rng.normal(0.97, 0.05, n), 0.5, 1.0)

    # Low-sensitivity public endpoints, occasionally auth.
    endpoint_sensitivity = np.clip(rng.choice(
        [0.10, 0.10, 0.10, 0.25, 0.30, 0.45, 0.55],
        size=n,
        p=[0.30, 0.18, 0.12, 0.15, 0.10, 0.08, 0.07],
    ) + rng.normal(0, 0.02, n), 0.05, 0.6)

    rolling_frequency = np.clip(rng.gamma(1.4, 0.18, n), 0.0, 1.5)

    matrix = np.column_stack([
        inter_arrival,
        payload_size,
        payload_entropy,
        req_resp_ratio,
        traversal_velocity,
        unique_endpoints,
        burst_density,
        session_duration,
        session_request_count,
        auth_failure_ratio,
        ua_consistency,
        endpoint_sensitivity,
        rolling_frequency,
    ])
    assert matrix.shape[1] == len(config.FEATURE_NAMES)
    return matrix
