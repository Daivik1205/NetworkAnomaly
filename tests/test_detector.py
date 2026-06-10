import numpy as np
import pytest

from xaegis.ml.baseline import generate_baseline
from xaegis.ml.detector import DetectionEngine


@pytest.fixture(scope="module")
def engine():
    eng = DetectionEngine()
    eng.train(seed=7)
    return eng


def test_baseline_scores_low(engine):
    report = engine._self_test(generate_baseline(seed=7))
    # Normal traffic must, on average, sit in the low band.
    assert report["baseline_mean_score"] < 25
    assert report["baseline_p95_score"] < 60


def test_normal_vector_low_score(engine):
    # A vector resembling the baseline median should score low.
    median = np.median(generate_baseline(seed=7), axis=0).tolist()
    result = engine.score_vector(median)
    assert result.anomaly_score < 35
    assert result.risk_level in ("Normal", "Low Risk", "Suspicious")


def test_anomalous_vector_high_score(engine):
    # Honeypot hit: fast, huge high-entropy payload, heavy traversal & bursts.
    malicious = [
        0.01,    # inter_arrival_time (machine pace)
        5000.0,  # payload_size
        7.8,     # payload_entropy
        9.0,     # req_resp_ratio
        3.0,     # traversal_velocity
        20.0,    # unique_endpoint_count
        40.0,    # burst_density
        1.0,     # session_duration
        80.0,    # session_request_count
        0.95,    # auth_failure_ratio
        0.1,     # user_agent_consistency
        1.0,     # endpoint_sensitivity (honeypot)
        15.0,    # rolling_frequency
    ]
    result = engine.score_vector(malicious)
    assert result.anomaly_score > 60
    assert result.risk_level in ("High Risk", "Critical")


def test_model_scores_present(engine):
    result = engine.score_vector(np.median(generate_baseline(seed=7), axis=0).tolist())
    assert set(result.model_scores) == {"isolation_forest", "lof", "one_class_svm"}
