"""Machine Learning Detection Engine.

An ensemble of three unsupervised anomaly detectors trained on normal traffic:

    * Isolation Forest
    * Local Outlier Factor (novelty mode)
    * One-Class SVM

Each model's raw decision function is calibrated against the baseline
distribution and mapped onto a 0..100 anomaly scale, then blended into an
ensemble anomaly score. The same artifact is reused for SHAP explanations.
"""
from __future__ import annotations

import pickle
from dataclasses import dataclass

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler
from sklearn.svm import OneClassSVM

import config
from xaegis.common.models import DetectionResult
from xaegis.ml.baseline import generate_baseline

MODEL_PATH = config.MODELS_DIR / "xaegis_models.pkl"


def _sigmoid(x: np.ndarray | float) -> np.ndarray | float:
    return 1.0 / (1.0 + np.exp(-x))


@dataclass
class _Calibration:
    p50: float
    p95: float


class DetectionEngine:
    """Trains, persists, loads and runs the anomaly ensemble."""

    def __init__(self) -> None:
        self.scaler: StandardScaler | None = None
        self.iso: IsolationForest | None = None
        self.lof: LocalOutlierFactor | None = None
        self.svm: OneClassSVM | None = None
        self.calib: dict[str, _Calibration] = {}
        self.background: np.ndarray | None = None  # scaled baseline for SHAP

    # ------------------------------------------------------------------ #
    # Training
    # ------------------------------------------------------------------ #
    def train(self, seed: int = 42) -> dict:
        X = generate_baseline(seed=seed)
        self.scaler = StandardScaler().fit(X)
        Xs = self.scaler.transform(X)

        self.iso = IsolationForest(
            n_estimators=200, contamination=0.02, random_state=seed
        ).fit(Xs)
        self.lof = LocalOutlierFactor(
            n_neighbors=25, novelty=True, contamination=0.02
        ).fit(Xs)
        self.svm = OneClassSVM(kernel="rbf", gamma="scale", nu=0.03).fit(Xs)

        # Calibrate each model's anomaly indicator on the baseline itself.
        for name, raw in self._raw_anomaly(Xs).items():
            self.calib[name] = _Calibration(
                p50=float(np.percentile(raw, 50)),
                p95=float(np.percentile(raw, 95)),
            )

        # Keep a small background sample for SHAP (subsampled for speed).
        rng = np.random.default_rng(seed)
        idx = rng.choice(Xs.shape[0], size=min(100, Xs.shape[0]), replace=False)
        self.background = Xs[idx]
        return self._self_test(X)

    def _raw_anomaly(self, Xs: np.ndarray) -> dict[str, np.ndarray]:
        """Per-model raw anomaly indicator (higher = more anomalous)."""
        return {
            "isolation_forest": -self.iso.decision_function(Xs),
            "lof": -self.lof.decision_function(Xs),
            "one_class_svm": -self.svm.decision_function(Xs),
        }

    def _calibrated_scores(self, Xs: np.ndarray) -> dict[str, np.ndarray]:
        """Map raw anomaly indicators to a 0..100 scale per model."""
        out: dict[str, np.ndarray] = {}
        for name, raw in self._raw_anomaly(Xs).items():
            cal = self.calib[name]
            spread = max(cal.p95 - cal.p50, 1e-6)
            z = (raw - cal.p50) / spread          # 0 at median, 1 at p95
            out[name] = 100.0 * _sigmoid((z - 2.0) * 1.5)
        return out

    def _self_test(self, X: np.ndarray) -> dict:
        """Sanity check: how does normal baseline score after calibration?"""
        Xs = self.scaler.transform(X)
        scores = self._calibrated_scores(Xs)
        ensemble = self._ensemble(scores)
        return {
            "baseline_mean_score": float(np.mean(ensemble)),
            "baseline_p95_score": float(np.percentile(ensemble, 95)),
            "baseline_max_score": float(np.max(ensemble)),
        }

    @staticmethod
    def _ensemble(scores: dict[str, np.ndarray]) -> np.ndarray:
        total = np.zeros_like(next(iter(scores.values())))
        for name, weight in config.ENSEMBLE_WEIGHTS.items():
            total = total + weight * scores[name]
        return total

    # ------------------------------------------------------------------ #
    # Persistence
    # ------------------------------------------------------------------ #
    def save(self, path=MODEL_PATH) -> None:
        with open(path, "wb") as fh:
            pickle.dump(
                {
                    "scaler": self.scaler,
                    "iso": self.iso,
                    "lof": self.lof,
                    "svm": self.svm,
                    "calib": self.calib,
                    "background": self.background,
                    "feature_names": config.FEATURE_NAMES,
                },
                fh,
            )

    def load(self, path=MODEL_PATH) -> "DetectionEngine":
        with open(path, "rb") as fh:
            blob = pickle.load(fh)
        self.scaler = blob["scaler"]
        self.iso = blob["iso"]
        self.lof = blob["lof"]
        self.svm = blob["svm"]
        self.calib = blob["calib"]
        self.background = blob["background"]
        return self

    @property
    def is_ready(self) -> bool:
        return all(m is not None for m in (self.scaler, self.iso, self.lof, self.svm))

    # ------------------------------------------------------------------ #
    # Inference
    # ------------------------------------------------------------------ #
    def score_vector(self, vector: list[float]) -> DetectionResult:
        x = np.asarray(vector, dtype=float).reshape(1, -1)
        Xs = self.scaler.transform(x)
        per_model = {k: float(v[0]) for k, v in self._calibrated_scores(Xs).items()}
        ensemble = float(self._ensemble({k: np.array([v]) for k, v in per_model.items()})[0])
        ensemble = float(np.clip(ensemble, 0, 100))

        # Confidence: high when the three models agree (low dispersion) and the
        # signal is decisive (far from the 50 boundary).
        vals = np.array(list(per_model.values()))
        agreement = 1.0 - min(float(np.std(vals)) / 40.0, 1.0)
        decisiveness = abs(ensemble - 50.0) / 50.0
        confidence = float(np.clip(0.5 * agreement + 0.5 * decisiveness, 0.05, 0.99))

        return DetectionResult(
            anomaly_score=round(ensemble, 2),
            threat_score=round(ensemble, 2),  # provisional; gateway may boost
            confidence=round(confidence, 3),
            risk_level=config.risk_level(ensemble),
            model_scores={k: round(v, 2) for k, v in per_model.items()},
        )

    def anomaly_fn(self, Xs_scaled: np.ndarray) -> np.ndarray:
        """Ensemble anomaly (0..100) over already-scaled rows. Used by SHAP."""
        scores = self._calibrated_scores(Xs_scaled)
        return self._ensemble(scores)


# Process-local singleton, populated by load_or_train().
ENGINE = DetectionEngine()


def load_or_train() -> DetectionEngine:
    """Load persisted models, training & saving them on first run."""
    if ENGINE.is_ready:
        return ENGINE
    if MODEL_PATH.exists():
        ENGINE.load()
    else:
        ENGINE.train()
        ENGINE.save()
    return ENGINE
