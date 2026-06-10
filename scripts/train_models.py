"""Train and persist the XAEGIS anomaly-detection ensemble.

Usage:
    python scripts/train_models.py
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from xaegis.ml.detector import ENGINE, MODEL_PATH  # noqa: E402


def main() -> None:
    print("Training XAEGIS detection ensemble (Isolation Forest, LOF, One-Class SVM)...")
    report = ENGINE.train()
    ENGINE.save()
    print(f"Saved models -> {MODEL_PATH}")
    print("Baseline calibration self-test:")
    for k, v in report.items():
        print(f"  {k:24s}: {v:.2f}")
    print("\nA healthy baseline keeps mean score low (normal traffic ~ <20).")


if __name__ == "__main__":
    main()
