import time

from xaegis.classify.classifier import CLASSIFIER
from xaegis.common.models import DetectionResult, RequestContext


def _ctx(path="/search", body="", ua="Mozilla", query=""):
    return RequestContext(
        client_id="c", ip="1.1.1.1", method="POST", path=path, raw_path=path,
        user_agent=ua, body=body, timestamp=time.time(), query=query,
    )


def _det(score=10.0):
    return DetectionResult(score, score, 0.5, "Normal",
                           {"isolation_forest": score, "lof": score, "one_class_svm": score})


BASE_FEATURES = {
    "inter_arrival_time": 2.0, "payload_size": 30.0, "payload_entropy": 3.0,
    "req_resp_ratio": 0.2, "traversal_velocity": 0.1, "unique_endpoint_count": 2.0,
    "burst_density": 1.0, "session_duration": 10.0, "session_request_count": 2.0,
    "auth_failure_ratio": 0.0, "user_agent_consistency": 1.0,
    "endpoint_sensitivity": 0.25, "rolling_frequency": 0.3,
}


def test_sql_injection_detected():
    c = CLASSIFIER.classify(_ctx(body='{"query": "1 OR 1=1 --"}'), BASE_FEATURES, _det())
    assert c.attack_type == "SQL Injection"
    assert c.severity > 80


def test_xss_detected():
    c = CLASSIFIER.classify(
        _ctx(path="/feedback", body='{"message": "<script>alert(1)</script>"}'),
        BASE_FEATURES, _det())
    assert c.attack_type == "Cross-Site Scripting"


def test_honeypot_is_enumeration():
    feats = dict(BASE_FEATURES, endpoint_sensitivity=1.0)
    c = CLASSIFIER.classify(_ctx(path="/internal/secrets"), feats, _det())
    assert c.attack_type == "Directory Enumeration"


def test_normal_traffic():
    c = CLASSIFIER.classify(_ctx(path="/products", body='{"query":"firewall"}'), BASE_FEATURES, _det(8))
    assert c.attack_type == "Normal Traffic"
    assert c.severity == 0.0


def test_mixed_attack():
    body = '{"q": "<script>alert(1)</script> 1 UNION SELECT 1 -- ../etc/passwd"}'
    c = CLASSIFIER.classify(_ctx(body=body), BASE_FEATURES, _det())
    assert c.attack_type == "Mixed Attack"
