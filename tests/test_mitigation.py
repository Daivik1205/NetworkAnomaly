import time
import uuid

import config
from xaegis.mitigation.engine import MitigationEngine, FORWARD_ACTIONS
from xaegis.storage import db


def setup_module(module):
    db.init_db()


def _new_client():
    cid = f"test-{uuid.uuid4().hex[:8]}"
    db.upsert_client(cid, time.time())
    return cid


def test_allow_low_score():
    eng = MitigationEngine()
    d = eng.decide(_new_client(), 10.0)
    assert d.action == "ALLOW"
    assert d.action in FORWARD_ACTIONS
    assert d.response_code == 200


def test_throttle_band():
    eng = MitigationEngine()
    d = eng.decide(_new_client(), 50.0)
    assert d.action == "THROTTLE"
    assert d.response_code == 429


def test_temp_block_high_score():
    eng = MitigationEngine()
    d = eng.decide(_new_client(), 90.0)
    assert d.action == "TEMP_BLOCK"
    assert d.response_code == 403


def test_escalation_to_permanent():
    eng = MitigationEngine()
    cid = _new_client()
    now = time.time()
    actions = []
    for i in range(config.PERMABLOCK_STRIKES + 1):
        # advance past temp-block window each iteration so a new strike lands
        d = eng.decide(cid, 95.0, now=now + i * (config.TEMP_BLOCK_SECONDS + 1))
        actions.append(d.action)
    assert "PERMANENT_BLOCK" in actions
