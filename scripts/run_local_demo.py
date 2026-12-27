#!/usr/bin/env python3
"""Launch Local Mock Fly Sprites 2 Box Connector Gateway + BoxSprite Sentinel locally.

Starts two cleanly separated processes:
  1. Local Mock Box Connector Gateway on http://127.0.0.1:8787 (holds simulated org OAuth token)
  2. BoxSprite Sentinel Web UI & API on http://127.0.0.1:8080 (ZERO Box credentials in env!)

Press Ctrl+C (or send SIGTERM) to stop both servers cleanly.
"""
from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import httpx


PROJECT_ROOT = Path(__file__).resolve().parent.parent


def wait_for_http(url: str, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    with httpx.Client(timeout=1.0, trust_env=False) as client:
        while time.time() < deadline:
            try:
                r = client.get(url)
                if r.status_code < 500:
                    return
            except Exception:
                pass
            time.sleep(0.2)
    raise RuntimeError(f"Timed out waiting for {url}")


def main() -> int:
    gw_port = int(os.environ.get("MOCK_BOX_GATEWAY_PORT", "8787"))
    app_port = int(os.environ.get("SENTINEL_PORT", "8080"))

    running = True

    def _handle_stop(_signum: int, _frame: object) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGINT, _handle_stop)
    signal.signal(signal.SIGTERM, _handle_stop)

    base_env = dict(os.environ)
    base_env["PYTHONPATH"] = str(PROJECT_ROOT)

    gw_proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "boxsprite.mock_gateway:create_mock_box_gateway_app",
            "--factory",
            "--host",
            "127.0.0.1",
            "--port",
            str(gw_port),
        ],
        cwd=str(PROJECT_ROOT),
        env=base_env,
    )

    sentinel_env = dict(base_env)
    sentinel_env["SPRITES_GATEWAY_ORIGIN"] = f"http://127.0.0.1:{gw_port}"
    sentinel_env["BOX_CONNECTOR_BASE_URL"] = (
        f"http://127.0.0.1:{gw_port}/v1/gateway/box/conn_box_local"
    )
    sentinel_env["SPRITE_NAME"] = os.environ.get("SPRITE_NAME", "boxsprite-sentinel-local")
    sentinel_env["BOXSPRITE_DB_PATH"] = os.environ.get(
        "BOXSPRITE_DB_PATH", str(PROJECT_ROOT / "data" / "boxsprite_local.db")
    )

    app_proc = None
    try:
        wait_for_http(f"http://127.0.0.1:{gw_port}/v1/gateway/list")
        app_proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "boxsprite.app:create_default_app",
                "--factory",
                "--host",
                "127.0.0.1",
                "--port",
                str(app_port),
            ],
            cwd=str(PROJECT_ROOT),
            env=sentinel_env,
        )
        wait_for_http(f"http://127.0.0.1:{app_port}/api/health")
        print(f"\nMock Fly Sprites Box Gateway : http://127.0.0.1:{gw_port}/v1/gateway/list")
        print(f"BoxSprite Sentinel Dashboard : http://127.0.0.1:{app_port}/")
        print("Press Ctrl+C to stop both local servers.\n", flush=True)
        while running and gw_proc.poll() is None and app_proc.poll() is None:
            time.sleep(0.25)
    finally:
        for proc in (app_proc, gw_proc):
            if proc and proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
