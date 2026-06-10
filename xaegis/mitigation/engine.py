"""Mitigation Engine.

Maps a request's threat score (and the client's history) to an enforcement
action. Repeat offenders escalate: enough high-risk hits convert a temporary
block into a permanent one. Actions ALLOW/MONITOR forward to the backend; all
others short-circuit the request with the appropriate HTTP status.
"""
from __future__ import annotations

import time

import config
from xaegis.common.models import MitigationDecision
from xaegis.storage import db

# Actions that still reach the protected backend.
FORWARD_ACTIONS = {"ALLOW", "MONITOR"}

_RESPONSE_CODE = {
    "ALLOW": 200,
    "MONITOR": 200,
    "THROTTLE": 429,
    "AGGRESSIVE_THROTTLE": 429,
    "TEMP_BLOCK": 403,
    "PERMANENT_BLOCK": 403,
}


class MitigationEngine:
    def decide(self, client_id: str, threat_score: float, now: float | None = None) -> MitigationDecision:
        now = now or time.time()
        client = db.get_client(client_id)

        # 1) Honour existing blocks first.
        if client is not None:
            if client["block_status"] == "permanent":
                return MitigationDecision(
                    "PERMANENT_BLOCK",
                    f"Client permanently blocked after {client['strikes']} strikes.",
                    403,
                )
            if client["block_status"] == "temp_blocked" and now < client["block_until"]:
                remaining = int(client["block_until"] - now)
                return MitigationDecision(
                    "TEMP_BLOCK",
                    f"Client under temporary block ({remaining}s remaining).",
                    403,
                )
            if client["block_status"] == "temp_blocked" and now >= client["block_until"]:
                db.set_client_block(client_id, "active", 0, add_strike=False)

        # 2) Score-driven band.
        action = self._band(threat_score)

        # 3) Escalation bookkeeping for blocking actions.
        if action == "TEMP_BLOCK":
            db.set_client_block(client_id, "temp_blocked", now + config.TEMP_BLOCK_SECONDS, add_strike=True)
            refreshed = db.get_client(client_id)
            strikes = refreshed["strikes"] if refreshed else 1
            if strikes >= config.PERMABLOCK_STRIKES:
                db.set_client_block(client_id, "permanent", 0, add_strike=False)
                return MitigationDecision(
                    "PERMANENT_BLOCK",
                    f"Escalated to permanent block after {strikes} strikes.",
                    403,
                )
            return MitigationDecision(
                "TEMP_BLOCK",
                f"Critical threat score {threat_score:.0f}; temporary {config.TEMP_BLOCK_SECONDS}s block (strike {strikes}).",
                403,
            )

        reasons = {
            "ALLOW": f"Threat score {threat_score:.0f} within normal bounds; request forwarded.",
            "MONITOR": f"Threat score {threat_score:.0f} slightly elevated; allowed but flagged for monitoring.",
            "THROTTLE": f"Threat score {threat_score:.0f} suspicious; request rate-limited.",
            "AGGRESSIVE_THROTTLE": f"Threat score {threat_score:.0f} high risk; aggressive rate-limiting applied.",
        }
        return MitigationDecision(action, reasons[action], _RESPONSE_CODE[action])

    @staticmethod
    def _band(score: float) -> str:
        for lo, hi, action in config.MITIGATION_BANDS:
            if lo <= score < hi:
                return action
        return "TEMP_BLOCK"


ENGINE = MitigationEngine()
