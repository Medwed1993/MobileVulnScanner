from typing import Optional, List
"""
APK extraction tool via Genymotion/adb.

Usage:
    python tools/extract_apk.py --package com.fitr.app --out ./fitr.apk

Steps performed:
    1. Connect to running Genymotion emulator via adb
    2. Find installed APK path for the given package
    3. Pull APK to local output path
"""

import argparse
import subprocess
import sys
from pathlib import Path

ADB = "/Applications/Genymotion.app/Contents/MacOS/tools/adb"


def run(cmd: List[str], check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, check=check)


def connected_devices() -> List[str]:
    result = run([ADB, "devices"])
    devices = []
    for line in result.stdout.splitlines()[1:]:
        line = line.strip()
        if line and "device" in line and "offline" not in line:
            devices.append(line.split()[0])
    return devices


def find_apk_path(device: str, package: str) -> str:
    result = run([ADB, "-s", device, "shell", "pm", "path", package], check=False)
    if result.returncode != 0 or not result.stdout.strip():
        raise RuntimeError(
            f"Package '{package}' not found on device {device}.\n"
            "Make sure the app is installed in Genymotion."
        )
    # output: "package:/data/app/com.fitr.app-xxx/base.apk"
    return result.stdout.strip().split("package:")[-1]


def pull_apk(device: str, remote_path: str, local_path: str) -> None:
    result = run([ADB, "-s", device, "pull", remote_path, local_path])
    if result.returncode != 0:
        raise RuntimeError(f"adb pull failed: {result.stderr}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract APK from Genymotion via adb")
    parser.add_argument("--package", required=True, help="Android package name, e.g. com.fitr.app")
    parser.add_argument("--out", default="./app.apk", help="Local output path for the APK")
    parser.add_argument("--device", default=None, help="adb device serial (auto-detected if omitted)")
    args = parser.parse_args()

    print("[*] Checking adb devices...")
    devices = connected_devices()
    if not devices:
        print(
            "[!] No adb devices found.\n"
            "    1. Open Genymotion and start a virtual device\n"
            "    2. Make sure the device is booted and shows 'Online'\n"
            "    3. Re-run this script"
        )
        sys.exit(1)

    device = args.device or devices[0]
    print(f"[+] Using device: {device}")

    print(f"[*] Locating APK for package: {args.package}")
    remote_path = find_apk_path(device, args.package)
    print(f"[+] Remote path: {remote_path}")

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)

    print(f"[*] Pulling APK → {out}")
    pull_apk(device, remote_path, str(out))
    print(f"[+] Done! APK saved to: {out.resolve()}")


if __name__ == "__main__":
    main()
