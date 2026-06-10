"""Feature Extraction Engine.

Maintains rolling per-client state in memory and turns each inbound request into
the 13-dimensional feature vector consumed by the ML engine. The extractor is a
process-local singleton shared by the gateway middleware.
"""
from __future__ import annotations

import math
import threading
import time
from collections import deque
from dataclasses import dataclass, field

import config
from xaegis.common.models import RequestContext


def shannon_entropy(data: str) -> float:
    """Shannon entropy (bits/char) of a string, normalized to 0..8-ish range."""
    if not data:
        return 0.0
    counts: dict[str, int] = {}
    for ch in data:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(data)
    entropy = 0.0
    for c in counts.values():
        p = c / n
        entropy -= p * math.log2(p)
    return entropy


@dataclass
class ClientState:
    client_id: str
    first_seen: float
    session_start: float
    last_seen: float
    request_times: deque = field(default_factory=lambda: deque(maxlen=config.HISTORY_MAXLEN))
    endpoints: deque = field(default_factory=lambda: deque(maxlen=config.HISTORY_MAXLEN))
    unique_endpoints: set = field(default_factory=set)
    user_agents: deque = field(default_factory=lambda: deque(maxlen=20))
    first_user_agent: str = ""
    login_attempts: int = 0
    login_failures: int = 0
    session_request_count: int = 0
    resp_size_ewma: float = 512.0  # rolling avg response size, seeded sensibly


class ClientTracker:
    """Thread-safe registry of per-client rolling state."""

    def __init__(self) -> None:
        self._clients: dict[str, ClientState] = {}
        self._lock = threading.Lock()

    def _get_or_create(self, client_id: str, now: float, user_agent: str) -> ClientState:
        st = self._clients.get(client_id)
        if st is None:
            st = ClientState(
                client_id=client_id,
                first_seen=now,
                session_start=now,
                last_seen=now,
                first_user_agent=user_agent,
            )
            self._clients[client_id] = st
        # New session if the client has been idle beyond the timeout.
        elif now - st.last_seen > config.SESSION_TIMEOUT:
            st.session_start = now
            st.session_request_count = 0
            st.unique_endpoints = set()
            st.first_user_agent = user_agent
            st.login_attempts = 0
            st.login_failures = 0
        return st

    def record_response(self, client_id: str, resp_size: int, was_login: bool, failed: bool) -> None:
        """Called after the response is known so ratios/auth-stats stay accurate."""
        with self._lock:
            st = self._clients.get(client_id)
            if st is None:
                return
            # Exponential moving average of response sizes.
            st.resp_size_ewma = 0.7 * st.resp_size_ewma + 0.3 * max(resp_size, 1)
            if was_login:
                st.login_attempts += 1
                if failed:
                    st.login_failures += 1

    def extract(self, ctx: RequestContext) -> dict[str, float]:
        """Compute the full feature dictionary for a request, updating state."""
        now = ctx.timestamp
        with self._lock:
            st = self._get_or_create(ctx.client_id, now, ctx.user_agent)

            # First request of a session has no predecessor; use a neutral,
            # human-paced value so a lone request isn't mistaken for a flood.
            if st.session_request_count > 0:
                inter_arrival = max(0.0, min(now - st.last_seen, 60.0))
            else:
                inter_arrival = 2.0

            payload_size = float(len(ctx.body.encode("utf-8", errors="ignore")))
            entropy = shannon_entropy(ctx.body)

            # Request/response ratio uses the rolling response-size estimate.
            req_resp_ratio = payload_size / max(st.resp_size_ewma, 1.0)

            # Update rolling history.
            st.request_times.append(now)
            st.endpoints.append(ctx.path)
            st.unique_endpoints.add(ctx.path)
            st.user_agents.append(ctx.user_agent)
            st.session_request_count += 1

            # Burst density: requests in the last BURST_WINDOW seconds.
            burst = sum(1 for t in st.request_times if now - t <= config.BURST_WINDOW)

            # Rolling frequency: req/sec over ROLLING_WINDOW.
            window_hits = [t for t in st.request_times if now - t <= config.ROLLING_WINDOW]
            rolling_freq = len(window_hits) / config.ROLLING_WINDOW

            session_duration = now - st.session_start
            unique_count = float(len(st.unique_endpoints))

            # Traversal velocity: unique endpoints per second of session. The
            # denominator is floored to avoid a divide-by-near-zero spike on the
            # first requests of a brand-new session.
            traversal_velocity = unique_count / max(session_duration, 10.0)

            # Auth failure ratio (session scoped).
            auth_ratio = (
                st.login_failures / st.login_attempts if st.login_attempts > 0 else 0.0
            )

            # User-agent consistency: 1.0 if stable, decays with distinct UAs seen.
            distinct_uas = len(set(st.user_agents))
            ua_consistency = 1.0 / distinct_uas if distinct_uas else 1.0

            sensitivity = config.ENDPOINT_SENSITIVITY.get(ctx.path, config.DEFAULT_SENSITIVITY)

            st.last_seen = now

            return {
                "inter_arrival_time": round(inter_arrival, 4),
                "payload_size": payload_size,
                "payload_entropy": round(entropy, 4),
                "req_resp_ratio": round(req_resp_ratio, 4),
                "traversal_velocity": round(traversal_velocity, 4),
                "unique_endpoint_count": unique_count,
                "burst_density": float(burst),
                "session_duration": round(session_duration, 3),
                "session_request_count": float(st.session_request_count),
                "auth_failure_ratio": round(auth_ratio, 4),
                "user_agent_consistency": round(ua_consistency, 4),
                "endpoint_sensitivity": sensitivity,
                "rolling_frequency": round(rolling_freq, 4),
            }

    def snapshot(self) -> dict[str, dict]:
        with self._lock:
            return {
                cid: {
                    "session_request_count": st.session_request_count,
                    "unique_endpoints": len(st.unique_endpoints),
                    "login_failures": st.login_failures,
                }
                for cid, st in self._clients.items()
            }


def vectorize(features: dict[str, float]) -> list[float]:
    """Convert a feature dict into the contractually-ordered vector."""
    return [float(features[name]) for name in config.FEATURE_NAMES]


# Process-local singleton.
TRACKER = ClientTracker()
