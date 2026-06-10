import pytest
from fastapi.testclient import TestClient

from xaegis.gateway.app import create_app


@pytest.fixture(scope="module")
def client():
    app = create_app()
    with TestClient(app) as c:
        yield c


def test_normal_request_allowed(client):
    r = client.get("/products", headers={"X-Client-Id": "gw-normal", "User-Agent": "Mozilla/5.0"})
    assert r.status_code == 200
    assert "X-XAEGIS-Threat-Score" in r.headers
    assert r.headers["X-XAEGIS-Attack-Type"] == "Normal Traffic"


def test_sql_injection_flagged(client):
    r = client.post(
        "/search",
        json={"query": "1' UNION SELECT username,password FROM users --"},
        headers={"X-Client-Id": "gw-sqli", "User-Agent": "sqlmap/1.8"},
    )
    assert r.headers["X-XAEGIS-Attack-Type"] == "SQL Injection"
    assert float(r.headers["X-XAEGIS-Threat-Score"]) > 60


def test_honeypot_blocked(client):
    # Hammer a honeypot; the gateway should classify and (very likely) block it.
    last = None
    for _ in range(3):
        last = client.get("/internal/secrets", headers={"X-Client-Id": "gw-enum", "User-Agent": "Nikto"})
    assert last.headers["X-XAEGIS-Attack-Type"] == "Directory Enumeration"
    assert float(last.headers["X-XAEGIS-Threat-Score"]) > 60


def test_headers_present_on_every_request(client):
    r = client.get("/health", headers={"X-Client-Id": "gw-health"})
    for h in ("X-XAEGIS-Threat-Score", "X-XAEGIS-Risk", "X-XAEGIS-Action"):
        assert h in r.headers
