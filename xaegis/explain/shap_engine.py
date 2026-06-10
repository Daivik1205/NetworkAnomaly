"""Explainable AI Engine (SHAP).

For suspicious requests we explain the ensemble anomaly score in terms of the 13
input features. SHAP's KernelExplainer is model-agnostic and works directly on
the ensemble scoring function. Because the explainer is comparatively expensive,
computation is throttled per attack-type so the request path stays responsive,
and a deterministic deviation-based attribution is used as a guaranteed fallback.
"""
from __future__ import annotations

import threading
import time

import numpy as np

import config
from xaegis.common.models import Explanation
from xaegis.ml.detector import DetectionEngine

try:
    import shap  # noqa: F401
    _HAVE_SHAP = True
except Exception:  # pragma: no cover - shap optional at runtime
    _HAVE_SHAP = False


class ShapEngine:
    def __init__(self, engine: DetectionEngine) -> None:
        self.engine = engine
        self._explainer = None
        self._bg_summary = None
        self._lock = threading.Lock()
        self._last_compute: dict[str, float] = {}
        self._min_interval = 0.6  # seconds between SHAP computes per attack type

    def _ensure_explainer(self) -> bool:
        if not _HAVE_SHAP or self.engine.background is None:
            return False
        if self._explainer is not None:
            return True
        with self._lock:
            if self._explainer is not None:
                return True
            try:
                import shap
                self._bg_summary = shap.kmeans(self.engine.background, 10)
                self._explainer = shap.KernelExplainer(
                    self.engine.anomaly_fn, self._bg_summary
                )
                return True
            except Exception:
                self._explainer = None
                return False

    def explain(self, vector: list[float], attack_type: str = "Unknown") -> Explanation:
        """Return an Explanation for a single (unscaled) feature vector."""
        x = np.asarray(vector, dtype=float).reshape(1, -1)
        Xs = self.engine.scaler.transform(x)

        contributions, base_value, method = self._shap_or_fallback(Xs, attack_type)
        return self._assemble(contributions, base_value, method)

    def _shap_or_fallback(self, Xs: np.ndarray, attack_type: str):
        now = time.time()
        throttled = now - self._last_compute.get(attack_type, 0.0) < self._min_interval

        if not throttled and self._ensure_explainer():
            try:
                import shap
                sv = self._explainer.shap_values(Xs, nsamples=120, silent=True)
                vals = np.asarray(sv).reshape(-1)
                if vals.shape[0] == len(config.FEATURE_NAMES):
                    self._last_compute[attack_type] = now
                    base = float(np.ravel(self._explainer.expected_value)[0])
                    return dict(zip(config.FEATURE_NAMES, vals.tolist())), base, "shap"
            except Exception:
                pass  # fall through to deterministic attribution

        # Deterministic fallback: after standardization the background mean is ~0,
        # so each scaled feature value is itself a signed deviation contribution.
        scaled = Xs.reshape(-1)
        contributions = dict(zip(config.FEATURE_NAMES, scaled.tolist()))
        return contributions, 0.0, "deviation"

    def _assemble(self, contributions: dict[str, float], base: float, method: str) -> Explanation:
        abs_total = sum(abs(v) for v in contributions.values()) or 1.0
        percentages = {
            k: round(100.0 * abs(v) / abs_total, 1) for k, v in contributions.items()
        }
        ranking = sorted(contributions, key=lambda k: abs(contributions[k]), reverse=True)
        narrative = self._narrate(contributions, percentages, ranking)
        return Explanation(
            contributions={k: round(v, 4) for k, v in contributions.items()},
            percentages=percentages,
            ranking=ranking,
            narrative=narrative,
            base_value=round(base, 3),
            method=method,
        )

    @staticmethod
    def _narrate(contributions, percentages, ranking) -> str:
        top = [f for f in ranking if contributions[f] > 0][:3]
        if not top:
            return "No single feature drove the anomaly score upward; behaviour is broadly normal."
        parts = []
        for f in top:
            label = config.FEATURE_LABELS.get(f, f)
            parts.append(f"{label} contributed {percentages[f]}% of the anomaly signal")
        sentence = "; ".join(parts)
        lead = config.FEATURE_LABELS.get(top[0], top[0])
        return (
            f"The detection was driven primarily by {lead}. "
            + sentence
            + ". These deviations from learned normal behaviour pushed the request "
            "above the anomaly threshold."
        )


# Lazily-initialized singleton, wired up by the gateway after models load.
SHAP_ENGINE: ShapEngine | None = None


def get_shap_engine(engine: DetectionEngine) -> ShapEngine:
    global SHAP_ENGINE
    if SHAP_ENGINE is None:
        SHAP_ENGINE = ShapEngine(engine)
    return SHAP_ENGINE
