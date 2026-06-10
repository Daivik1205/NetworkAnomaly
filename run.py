"""XAEGIS launcher.

Trains the ML models on first run, then starts both processes:

    1. The API server (FastAPI gateway + protected backend) via uvicorn
    2. The SOC dashboard via Streamlit

Usage:
    python run.py            # start everything
    python run.py --train    # (re)train models then start
    python run.py --api      # API server only
    python run.py --dash     # dashboard only
"""
from __future__ import annotations

import argparse
import subprocess
import sys
import time

import requests

import config


def ensure_models(force: bool = False) -> None:
    from xaegis.ml.detector import ENGINE, MODEL_PATH

    if force or not MODEL_PATH.exists():
        print("[XAEGIS] Training ML ensemble on baseline traffic ...")
        report = ENGINE.train()
        ENGINE.save()
        print(f"[XAEGIS] Models trained & saved -> {MODEL_PATH}")
        print(f"[XAEGIS] Baseline self-test: {report}")
    else:
        print(f"[XAEGIS] Using existing models at {MODEL_PATH}")


def start_api() -> subprocess.Popen:
    print(f"[XAEGIS] Starting API gateway on {config.API_BASE_URL}")
    return subprocess.Popen([
        sys.executable, "-m", "uvicorn", "xaegis.gateway.app:app",
        "--host", config.API_HOST, "--port", str(config.API_PORT), "--log-level", "warning",
    ])


def start_dashboard() -> subprocess.Popen:
    print(f"[XAEGIS] Starting SOC dashboard on http://localhost:{config.DASHBOARD_PORT}")
    return subprocess.Popen([
        sys.executable, "-m", "streamlit", "run", "xaegis/dashboard/app.py",
        "--server.port", str(config.DASHBOARD_PORT),
        "--server.headless", "true",
        "--browser.gatherUsageStats", "false",
    ])


def wait_for_api(timeout: float = 30.0) -> bool:
    start = time.time()
    while time.time() - start < timeout:
        try:
            requests.get(f"{config.API_BASE_URL}/gateway/status", timeout=1.5)
            return True
        except requests.RequestException:
            time.sleep(0.5)
    return False


def main() -> None:
    parser = argparse.ArgumentParser(description="XAEGIS launcher")
    parser.add_argument("--train", action="store_true", help="retrain models before launch")
    parser.add_argument("--api", action="store_true", help="run API server only")
    parser.add_argument("--dash", action="store_true", help="run dashboard only")
    args = parser.parse_args()

    ensure_models(force=args.train)

    procs: list[subprocess.Popen] = []
    try:
        if args.dash:
            procs.append(start_dashboard())
        elif args.api:
            procs.append(start_api())
        else:
            procs.append(start_api())
            if wait_for_api():
                print("[XAEGIS] Gateway is online.")
            else:
                print("[XAEGIS] WARNING: gateway did not report ready in time; continuing.")
            procs.append(start_dashboard())
            print("\n" + "=" * 64)
            print("  XAEGIS is running")
            print(f"   • API gateway : {config.API_BASE_URL}")
            print(f"   • SOC console : http://localhost:{config.DASHBOARD_PORT}")
            print("  Press Ctrl+C to stop.")
            print("=" * 64 + "\n")

        for p in procs:
            p.wait()
    except KeyboardInterrupt:
        print("\n[XAEGIS] Shutting down ...")
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()


if __name__ == "__main__":
    main()
