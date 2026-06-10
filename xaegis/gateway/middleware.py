"""Security Gateway middleware — the heart of XAEGIS.

Every inbound request flows through here before it can reach the protected
backend:

    extract features -> ML ensemble -> threat scoring -> classification ->
    SHAP explanation (if suspicious) -> mitigation -> persist -> forward/deny

Nothing bypasses this pipeline.
"""
from __future__ import annotations

import re
import time

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

import config
from xaegis.classify.classifier import CLASSIFIER
from xaegis.common.models import GatewayEvent, RequestContext
from xaegis.explain.shap_engine import get_shap_engine
from xaegis.features.extractor import TRACKER, vectorize
from xaegis.ml.detector import load_or_train
from xaegis.mitigation.engine import ENGINE as MITIGATION, FORWARD_ACTIONS
from xaegis.storage import db

# Dynamic path templates -> normalized route key used for sensitivity lookups.
_NUMERIC_ID = re.compile(r"^/products/\d+$")


def normalize_path(path: str) -> str:
    if _NUMERIC_ID.match(path):
        return "/products/{id}"
    return path.rstrip("/") or "/"


def combine_threat(anomaly: float, severity: float) -> float:
    """Blend ML anomaly with signature severity.

    The dominant signal wins, with a small boost when both agree so a request
    that is simultaneously anomalous *and* signature-positive scores highest.
    """
    hi, lo = max(anomaly, severity), min(anomaly, severity)
    return float(min(100.0, hi + 0.15 * lo))


class SecurityGatewayMiddleware(BaseHTTPMiddleware):
    def __init__(self, app):
        super().__init__(app)
        self.engine = load_or_train()
        self.shap = get_shap_engine(self.engine)

    async def dispatch(self, request: Request, call_next):
        now = time.time()
        raw_path = request.url.path

        # Skip infrastructure / non-traffic noise so the SOC feed stays clean and
        # the gateway never flags its own health endpoints as enumeration.
        if raw_path in (
            "/favicon.ico", "/openapi.json", "/docs", "/redoc", "/gateway/status",
        ):
            return await call_next(request)

        body_bytes = await request.body()

        async def _receive():  # make the body re-readable by downstream handler
            return {"type": "http.request", "body": body_bytes, "more_body": False}

        request._receive = _receive

        body = body_bytes.decode("utf-8", errors="ignore")
        client_id = request.headers.get("x-client-id") or (
            request.client.host if request.client else "unknown"
        )
        ctx = RequestContext(
            client_id=client_id,
            ip=request.client.host if request.client else "0.0.0.0",
            method=request.method,
            path=normalize_path(raw_path),
            raw_path=raw_path,
            user_agent=request.headers.get("user-agent", ""),
            body=body,
            timestamp=now,
            query=str(request.url.query or ""),
        )

        # ---- Pipeline ----------------------------------------------------
        features = TRACKER.extract(ctx)
        vector = vectorize(features)
        detection = self.engine.score_vector(vector)
        classification = CLASSIFIER.classify(ctx, features, detection)

        threat_score = combine_threat(detection.anomaly_score, classification.severity)
        risk = config.risk_level(threat_score)

        mitigation = MITIGATION.decide(client_id, threat_score, now)

        explanation = None
        if threat_score >= config.SHAP_THRESHOLD:
            explanation = self.shap.explain(vector, classification.attack_type)

        # ---- Enforce -----------------------------------------------------
        if mitigation.action in FORWARD_ACTIONS:
            downstream = await call_next(request)
            resp_body = b"".join([chunk async for chunk in downstream.body_iterator])
            resp_size = len(resp_body)
            status = downstream.status_code
            response = Response(
                content=resp_body,
                status_code=status,
                headers=dict(downstream.headers),
                media_type=downstream.media_type,
            )
            # Strip stale content-length we may have copied before re-wrapping.
            response.headers["content-length"] = str(resp_size)
        else:
            payload = {
                "detail": "Request denied by XAEGIS security gateway",
                "action": mitigation.action,
                "reason": mitigation.reason,
                "threat_score": round(threat_score, 1),
                "attack_type": classification.attack_type,
            }
            response = JSONResponse(status_code=mitigation.response_code, content=payload)
            resp_size = len(response.body)
            status = mitigation.response_code

        # ---- Update rolling auth/response state --------------------------
        was_login = ctx.path == "/auth/login"
        failed_login = was_login and status == 401
        TRACKER.record_response(client_id, resp_size, was_login, failed_login)

        # ---- Persist & annotate ------------------------------------------
        event = GatewayEvent(
            timestamp=now,
            client_id=client_id,
            ip=ctx.ip,
            method=ctx.method,
            endpoint=ctx.path,
            raw_path=raw_path,
            user_agent=ctx.user_agent,
            attack_type=classification.attack_type,
            threat_score=round(threat_score, 2),
            anomaly_score=detection.anomaly_score,
            confidence=detection.confidence,
            risk_level=risk,
            model_scores=detection.model_scores,
            mitigation_action=mitigation.action,
            mitigation_reason=mitigation.reason,
            response_code=status,
            features=features,
            explanation=self._explanation_dict(explanation, classification),
            payload_snippet=body[:200],
        )
        db.upsert_client(client_id, now)
        db.insert_event(event.as_row())

        # Surface the decision in headers for transparency / debugging.
        response.headers["X-XAEGIS-Threat-Score"] = str(round(threat_score, 1))
        response.headers["X-XAEGIS-Risk"] = risk
        response.headers["X-XAEGIS-Action"] = mitigation.action
        response.headers["X-XAEGIS-Attack-Type"] = classification.attack_type
        return response

    @staticmethod
    def _explanation_dict(explanation, classification):
        if explanation is None:
            return None
        d = {
            "contributions": explanation.contributions,
            "percentages": explanation.percentages,
            "ranking": explanation.ranking,
            "narrative": explanation.narrative,
            "base_value": explanation.base_value,
            "method": explanation.method,
            "signatures": classification.signatures,
            "detail": classification.detail,
        }
        return d
