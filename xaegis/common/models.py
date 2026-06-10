"""Shared data structures passed between the gateway's processing stages."""
from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from typing import Any


@dataclass
class RequestContext:
    """Everything we know about an inbound request as it enters the gateway."""

    client_id: str
    ip: str
    method: str
    path: str            # normalized route template, e.g. /products/{id}
    raw_path: str        # actual path that was hit
    user_agent: str
    body: str
    timestamp: float
    headers: dict[str, str] = field(default_factory=dict)
    query: str = ""


@dataclass
class DetectionResult:
    """Output of the ML ensemble for a single request."""

    anomaly_score: float          # 0..100, raw ensemble anomaly
    threat_score: float           # 0..100, final threat score
    confidence: float             # 0..1
    risk_level: str
    model_scores: dict[str, float]  # per-model 0..100 anomaly contributions

    def to_json(self) -> str:
        return json.dumps(self.model_scores)


@dataclass
class Classification:
    """Threat category decision for a request."""

    attack_type: str
    signatures: list[str] = field(default_factory=list)
    detail: str = ""
    severity: float = 0.0   # 0..100 signature-driven severity hint


@dataclass
class MitigationDecision:
    action: str
    reason: str
    response_code: int


@dataclass
class Explanation:
    """SHAP-style explanation of why a request scored the way it did."""

    contributions: dict[str, float]   # feature -> signed contribution
    percentages: dict[str, float]     # feature -> abs contribution share (0..100)
    ranking: list[str]                # features ordered by importance
    narrative: str                    # human readable summary
    base_value: float = 0.0
    method: str = "shap"

    def to_json(self) -> str:
        return json.dumps(asdict(self))


@dataclass
class GatewayEvent:
    """A fully processed request, ready to be persisted and visualized."""

    timestamp: float
    client_id: str
    ip: str
    method: str
    endpoint: str
    raw_path: str
    user_agent: str
    attack_type: str
    threat_score: float
    anomaly_score: float
    confidence: float
    risk_level: str
    model_scores: dict[str, float]
    mitigation_action: str
    mitigation_reason: str
    response_code: int
    features: dict[str, float]
    explanation: dict[str, Any] | None
    payload_snippet: str

    def as_row(self) -> dict[str, Any]:
        return {
            "ts": self.timestamp,
            "client_id": self.client_id,
            "ip": self.ip,
            "method": self.method,
            "endpoint": self.endpoint,
            "raw_path": self.raw_path,
            "user_agent": self.user_agent,
            "attack_type": self.attack_type,
            "threat_score": self.threat_score,
            "anomaly_score": self.anomaly_score,
            "confidence": self.confidence,
            "risk_level": self.risk_level,
            "model_scores": json.dumps(self.model_scores),
            "mitigation_action": self.mitigation_action,
            "mitigation_reason": self.mitigation_reason,
            "response_code": self.response_code,
            "features": json.dumps(self.features),
            "explanation": json.dumps(self.explanation) if self.explanation else None,
            "payload_snippet": self.payload_snippet,
        }
