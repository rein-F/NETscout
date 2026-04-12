#!/usr/bin/env python3
from __future__ import annotations

import ipaddress
import itertools
import os
import sys
import threading
import time
from typing import List, Optional, Tuple

from wifi_scanner import (
    Device,
    check_common_access,
    cidr_from_ip_and_mask,
    get_active_ipv4_and_mask,
    get_interface_subnets,
    scan_subnet,
)

DEFAULT_TIMEOUT = 250
DEFAULT_WORKERS = 96
UI_WIDTH = 80
INTRO_DELAY = 0.03

COLOR_ENABLED = sys.stdout.isatty() and os.getenv("NO_COLOR") is None

LOGO_LINES = [
    "_   _ _____ _____ ____   ____  ___  _   _ _____",
    "| \\ | | ____|_   _/ ___| / ___|/ _ \\| \\ | |_   _|",
    "|  \\| |  _|   | | \\___ \\| |   | | | |  \\| | | |",
    "| |\\  | |___  | |  ___) | |___| |_| | |\\  | | |",
    "|_| \\_|_____| |_| |____/ \\____|\\___/|_| \\_| |_|",
]


def color(text: str, code: str) -> str:
    if not COLOR_ENABLED:
        return text
    return f"\033[{code}m{text}\033[0m"


def clear_screen() -> None:
    os.system("cls" if os.name == "nt" else "clear")


def box_line(text: str = "", width: int = UI_WIDTH) -> str:
    inner = width - 2
    return f"|{text[:inner].ljust(inner)}|"


def print_rule() -> None:
    print(color("=" * UI_WIDTH, "36"))


def center_text(text: str, width: int = UI_WIDTH) -> str:
    return text.center(width)


def intro_animation() -> None:
    if not sys.stdout.isatty() or os.getenv("NETSCOUT_NO_ANIM"):
        return

    clear_screen()
    print(color(center_text("Initializing NETSCOUT..."), "36"))
    bar_width = 44
    for i in range(bar_width + 1):
        filled = "#" * i
        empty = "-" * (bar_width - i)
        percent = int((i / bar_width) * 100)
        sys.stdout.write(f"\r[{filled}{empty}] {percent:3d}%")
        sys.stdout.flush()
        time.sleep(INTRO_DELAY)
    print("\n")


def print_banner(
    timeout_ms: int,
    workers: int,
    last_subnet: str,
    last_count: int,
    last_mode: str,
    last_scan_time: str,
) -> None:
    print(color("┌" + "─" * (UI_WIDTH - 2) + "┐", "36"))

    for line in LOGO_LINES:
        print(color("│" + line.center(UI_WIDTH - 2) + "│", "1;36"))

    print(color("│" + "SYSTEM: NETSCOUT".center(UI_WIDTH - 2) + "│", "90"))
    print(color("│" + "Advanced Terminal Network Scanner".center(UI_WIDTH - 2) + "│", "90"))
    print(color("│" + "Developer: rein-F (Saugat Sapkota)".center(UI_WIDTH - 2) + "│", "1;33"))

    print(color("├" + "─" * (UI_WIDTH - 2) + "┤", "36"))

    print(color("│  STATUS".ljust(UI_WIDTH - 1) + "│", "1;32"))
    print(color("│" + "─" * (UI_WIDTH - 2) + "│", "36"))

    print(box_line(f"Mode          : {last_mode}"))
    print(box_line(f"Subnet        : {last_subnet}"))
    print(box_line(f"Devices Found : {last_count}"))
    print(box_line(f"Last Scan     : {last_scan_time}"))

    print(color("│" + "─" * (UI_WIDTH - 2) + "│", "36"))
    print(color("│  SETTINGS".ljust(UI_WIDTH - 1) + "│", "1;35"))
    print(color("│" + "─" * (UI_WIDTH - 2) + "│", "36"))

    print(box_line(f"Timeout       : {timeout_ms} ms"))
    print(box_line(f"Workers       : {workers}"))

    print(color("├" + "─" * (UI_WIDTH - 2) + "┤", "36"))
    print(color("│" + "Authorized networks only".center(UI_WIDTH - 2) + "│", "31"))
    print(color("└" + "─" * (UI_WIDTH - 2) + "┘", "36"))

def prompt_choice() -> str:
    print(color("\n[ SCAN OPTIONS ]", "1;34"))
    print(color("  1 ▶ Auto Scan", "36"))
    print(color("  2 ▶ Wi-Fi Scan", "36"))
    print(color("  3 ▶ LAN Scan", "36"))
    print(color("  4 ▶ Custom Subnet", "36"))

    print(color("\n[ TOOLS ]", "1;33"))
    print(color("  5 ▶ Access Check", "36"))
    print(color("  6 ▶ Settings", "36"))

    print(color("\n  Q ▶ Quit\n", "31"))

    return input(color("➤ Select option: ", "1;32")).strip().lower()


def prompt_settings(timeout_ms: int, workers: int) -> Tuple[int, int]:
    t_raw = input(f"Timeout ms [{timeout_ms}]: ").strip()
    if t_raw:
        try:
            t_val = int(t_raw)
            if 50 <= t_val <= 2000:
                timeout_ms = t_val
        except ValueError:
            pass

    w_raw = input(f"Workers [{workers}]: ").strip()
    if w_raw:
        try:
            w_val = int(w_raw)
            if 1 <= w_val <= 512:
                workers = w_val
        except ValueError:
            pass

    return timeout_ms, workers


def resolve_subnet_for_mode(mode: str) -> str:
    if mode == "auto":
        ip, mask = get_active_ipv4_and_mask()
        return cidr_from_ip_and_mask(ip, mask)

    subnets = get_interface_subnets()
    if mode in subnets:
        return subnets[mode]

    if mode == "wifi":
        raise RuntimeError("No active Wi-Fi adapter with IPv4 was found.")
    if mode == "lan":
        raise RuntimeError("No active LAN/Ethernet adapter with IPv4 was found.")

    raise RuntimeError("Invalid scan mode.")


def prompt_custom_subnet() -> str:
    raw = input("CIDR (e.g. 192.168.1.0/24): ").strip()
    if not raw:
        raise RuntimeError("Subnet is required.")
    return str(ipaddress.ip_network(raw, strict=False))


def run_scan_with_spinner(subnet: str, timeout_ms: int, workers: int) -> Tuple[List[Device], float]:
    devices: List[Device] = []
    error: List[Exception] = []

    def worker() -> None:
        try:
            devices.extend(scan_subnet(subnet=subnet, timeout_ms=timeout_ms, workers=workers))
        except Exception as exc:
            error.append(exc)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()

    spinner = itertools.cycle("|/-\\")
    start = time.time()
    while thread.is_alive():
        elapsed = time.time() - start
        sys.stdout.write(f"\r[ {next(spinner)} ] Scanning {subnet} ({elapsed:.1f}s)")
        sys.stdout.flush()
        time.sleep(0.1)

    thread.join()
    sys.stdout.write("\r" + " " * 80 + "\r")
    sys.stdout.flush()

    if error:
        raise error[0]

    return devices, time.time() - start


def print_devices_table(devices: List[Device]) -> None:
    if not devices:
        print("No active devices found.")
        return

    idx_w = max(2, len(str(len(devices))))
    ip_w = max(2, max(len(d.ip) for d in devices))
    mac_w = max(3, max(len(d.mac) for d in devices))
    host_w = max(8, max(len(d.hostname) for d in devices))

    header = f"{'#':>{idx_w}}  {'IP':<{ip_w}}  {'MAC':<{mac_w}}  {'HOSTNAME':<{host_w}}"
    print(header)
    print("-" * len(header))

    for i, d in enumerate(devices, start=1):
        print(f"{i:>{idx_w}}  {d.ip:<{ip_w}}  {d.mac:<{mac_w}}  {d.hostname:<{host_w}}")


def resolve_device_ip(devices: List[Device], choice: str) -> Optional[str]:
    if not choice:
        return None

    if choice.isdigit():
        idx = int(choice)
        if 1 <= idx <= len(devices):
            return devices[idx - 1].ip

    try:
        ipaddress.IPv4Address(choice)
        return choice
    except Exception:
        return None


def access_check_flow(devices: List[Device]) -> None:
    if not devices:
        print("No scan results available yet.")
        return

    print("Enter a device index or IP for access check.")
    raw = input("Target> ").strip()
    ip = resolve_device_ip(devices, raw)
    if not ip:
        print("Invalid target.")
        return

    rows = check_common_access(ip)
    open_rows = [row for row in rows if row["open"]]

    print(f"Access check for {ip}:")
    if not open_rows:
        print("No common ports detected as open.")
        return

    for row in open_rows:
        print(f"- {row['label']}: open")


def pause() -> None:
    input("\nPress Enter to continue...")


def main() -> int:
    timeout_ms = DEFAULT_TIMEOUT
    workers = DEFAULT_WORKERS
    last_subnet = "-"
    last_mode = "-"
    last_scan_time = "-"
    last_devices: List[Device] = []

    intro_animation()

    while True:
        clear_screen()
        print_banner(
            timeout_ms,
            workers,
            last_subnet,
            len(last_devices),
            last_mode,
            last_scan_time,
        )
        try:
            choice = prompt_choice()
        except KeyboardInterrupt:
            print("\nExiting.")
            return 0

        if choice in {"q", "quit", "exit"}:
            return 0

        if choice == "6":
            timeout_ms, workers = prompt_settings(timeout_ms, workers)
            continue

        if choice == "5":
            access_check_flow(last_devices)
            pause()
            continue

        try:
            if choice == "1":
                last_mode = "auto"
                last_subnet = resolve_subnet_for_mode("auto")
            elif choice == "2":
                last_mode = "wifi"
                last_subnet = resolve_subnet_for_mode("wifi")
            elif choice == "3":
                last_mode = "lan"
                last_subnet = resolve_subnet_for_mode("lan")
            elif choice == "4":
                last_mode = "custom"
                last_subnet = prompt_custom_subnet()
            else:
                print("Invalid selection.")
                pause()
                continue

            print(f"Starting scan: {last_subnet}")
            last_devices, elapsed = run_scan_with_spinner(last_subnet, timeout_ms, workers)
            last_scan_time = time.strftime("%H:%M:%S")
            print_devices_table(last_devices)
            print(f"\nFound {len(last_devices)} device(s) in {elapsed:.2f}s")
        except Exception as exc:
            print(f"Error: {exc}")

        pause()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
