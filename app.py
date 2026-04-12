#!/usr/bin/env python3
from __future__ import annotations

import argparse
import ipaddress
import time
from dataclasses import asdict
from threading import Lock
from typing import Any, Dict, List

from flask import Flask, jsonify, render_template, request

from wifi_scanner import (
    check_common_access,
    cidr_from_ip_and_mask,
    get_active_ipv4_and_mask,
    get_interface_subnets,
    scan_subnet,
)

app = Flask(__name__)
scan_lock = Lock()


@app.get("/")
def home() -> str:
    return render_template("index.html")


def get_default_subnet() -> str:
    ip, mask = get_active_ipv4_and_mask()
    return cidr_from_ip_and_mask(ip, mask)


def resolve_subnet_for_mode(mode: str) -> str:
    if mode == "auto":
        return get_default_subnet()

    subnets = get_interface_subnets()
    if mode in subnets:
        return subnets[mode]

    if mode == "wifi":
        raise RuntimeError("No active Wi-Fi adapter with IPv4 was found.")
    if mode == "lan":
        raise RuntimeError("No active LAN/Ethernet adapter with IPv4 was found.")

    raise RuntimeError("Invalid scan mode.")


@app.get("/api/defaults")
def api_defaults() -> Any:
    try:
        interface_subnets = get_interface_subnets()
        return jsonify(
            {
                "ok": True,
                "defaultSubnet": get_default_subnet(),
                "wifiSubnet": interface_subnets.get("wifi"),
                "lanSubnet": interface_subnets.get("lan"),
                "defaultTimeout": 250,
                "defaultWorkers": 96,
            }
        )
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 500


@app.post("/api/scan")
def api_scan() -> Any:
    payload: Dict[str, Any] = request.get_json(silent=True) or {}

    mode = str(payload.get("mode", "auto")).lower().strip()
    timeout = int(payload.get("timeout", 250))
    workers = int(payload.get("workers", 96))

    if mode not in {"auto", "wifi", "lan"}:
        return jsonify({"ok": False, "error": "mode must be one of: auto, wifi, lan"}), 400
    if timeout < 50 or timeout > 2000:
        return jsonify({"ok": False, "error": "timeout must be in range 50-2000 ms"}), 400
    if workers < 1 or workers > 512:
        return jsonify({"ok": False, "error": "workers must be in range 1-512"}), 400

    try:
        subnet_raw = payload.get("subnet")
        subnet = (
            str(ipaddress.ip_network(subnet_raw, strict=False))
            if subnet_raw
            else resolve_subnet_for_mode(mode)
        )
    except RuntimeError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    except Exception:
        return jsonify({"ok": False, "error": "Invalid subnet. Example: 192.168.1.0/24"}), 400

    if not scan_lock.acquire(blocking=False):
        return jsonify({"ok": False, "error": "A scan is already running. Please wait."}), 409

    try:
        started_at = time.time()
        devices = scan_subnet(subnet=subnet, timeout_ms=timeout, workers=workers)
        elapsed = time.time() - started_at

        device_rows: List[Dict[str, Any]] = [asdict(d) for d in devices]
        return jsonify(
            {
                "ok": True,
                "subnet": subnet,
                "mode": mode,
                "durationSec": round(elapsed, 2),
                "count": len(device_rows),
                "devices": device_rows,
                "scannedAt": int(time.time()),
            }
        )
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 500
    finally:
        scan_lock.release()


@app.post("/api/disconnect")
def api_disconnect() -> Any:
    payload: Dict[str, Any] = request.get_json(silent=True) or {}
    ip = str(payload.get("ip", "")).strip()
    if not ip:
        return jsonify({"ok": False, "error": "ip is required"}), 400

    return jsonify(
        {
            "ok": True,
            "message": f"Disconnect request queued for {ip} (safe mode placeholder).",
        }
    )


@app.post("/api/access")
def api_access() -> Any:
    payload: Dict[str, Any] = request.get_json(silent=True) or {}
    ip = str(payload.get("ip", "")).strip()
    timeout_ms = int(payload.get("timeout", 250))

    if not ip:
        return jsonify({"ok": False, "error": "ip is required"}), 400

    try:
        ipaddress.IPv4Address(ip)
    except Exception:
        return jsonify({"ok": False, "error": "Invalid IPv4 address"}), 400

    access_rows = check_common_access(ip, timeout_ms=timeout_ms)
    open_count = sum(1 for row in access_rows if row["open"])

    return jsonify(
        {
            "ok": True,
            "ip": ip,
            "access": access_rows,
            "openCount": open_count,
            "message": f"Access check complete for {ip}: {open_count} open common port(s).",
        }
    )


def run_web() -> None:
    app.run(host="127.0.0.1", port=5050, debug=False)


def main() -> int:
    parser = argparse.ArgumentParser(description="NetScout web dashboard or terminal UI")
    parser.add_argument("--tui", action="store_true", help="Run the terminal UI")
    parser.add_argument("--web", action="store_true", help="Run the web dashboard")
    args = parser.parse_args()

    if args.tui and args.web:
        raise SystemExit("Choose only one mode: --tui or --web")

    if args.tui:
        from netscout_tui import main as tui_main

        return int(tui_main())

    run_web()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
