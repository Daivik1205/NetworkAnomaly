import time

import config
from xaegis.features.extractor import ClientTracker, shannon_entropy, vectorize
from xaegis.common.models import RequestContext


def _ctx(client_id="c1", path="/products", body="", ua="ua", ts=None):
    return RequestContext(
        client_id=client_id, ip="1.2.3.4", method="GET", path=path,
        raw_path=path, user_agent=ua, body=body, timestamp=ts or time.time(),
    )


def test_entropy_bounds():
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abcdefgh") > 2.0


def test_extract_returns_all_features():
    tracker = ClientTracker()
    feats = tracker.extract(_ctx())
    assert set(feats.keys()) == set(config.FEATURE_NAMES)
    assert len(vectorize(feats)) == len(config.FEATURE_NAMES)


def test_session_request_count_increments():
    tracker = ClientTracker()
    t0 = time.time()
    tracker.extract(_ctx(ts=t0))
    feats = tracker.extract(_ctx(ts=t0 + 1))
    assert feats["session_request_count"] == 2
    assert feats["unique_endpoint_count"] == 1  # same endpoint


def test_unique_endpoints_tracked():
    tracker = ClientTracker()
    t0 = time.time()
    tracker.extract(_ctx(path="/products", ts=t0))
    feats = tracker.extract(_ctx(path="/search", ts=t0 + 1))
    assert feats["unique_endpoint_count"] == 2


def test_honeypot_sensitivity_is_max():
    tracker = ClientTracker()
    feats = tracker.extract(_ctx(path="/internal/secrets"))
    assert feats["endpoint_sensitivity"] == 1.0
