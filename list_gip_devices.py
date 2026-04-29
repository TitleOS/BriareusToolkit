"""
List GIP (GameInput Protocol) devices by their Win32 device paths.

Uses PowerShell to enumerate HID devices via Get-PnpDevice.
"""

import subprocess


def enumerate_gip_devices() -> list[str]:
    cmd = [
        "powershell", "-NoProfile", "-Command",
        "Get-PnpDevice -Class HIDClass -Status OK | "
        "Where-Object { $_.FriendlyName -match 'Xbox|Gamepad|Controller' } | "
        "Select-Object InstanceId | "
        "ConvertTo-Json -Compress"
    ]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode != 0:
            return []
        if not result.stdout.strip():
            return []
        import json
        data = json.loads(result.stdout)
        if isinstance(data, dict):
            data = [data]
        devices = []
        for d in data:
            instance_id = d.get("InstanceId", "")
            if instance_id:
                devices.append("\\\\?\\" + instance_id)
        return devices
    except Exception:
        return []


def enumerate_all_hid_devices() -> list[str]:
    cmd = [
        "powershell", "-NoProfile", "-Command",
        "Get-PnpDevice -Class HIDClass -Status OK | "
        "Select-Object InstanceId | "
        "ConvertTo-Json -Compress"
    ]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode != 0:
            return []
        if not result.stdout.strip():
            return []
        import json
        data = json.loads(result.stdout)
        if isinstance(data, dict):
            data = [data]
        devices = []
        for d in data:
            instance_id = d.get("InstanceId", "")
            if instance_id:
                devices.append("\\\\?\\" + instance_id)
        return devices
    except Exception:
        return []


if __name__ == "__main__":
    import sys

    if len(sys.argv) > 1 and sys.argv[1] == "--help":
        print("Usage: python list_gip_devices.py [--all]")
        print("  --all   List all HID devices instead of just GIP devices")
        sys.exit(0)

    all_hid = len(sys.argv) > 1 and sys.argv[1] == "--all"

    if all_hid:
        devices = enumerate_all_hid_devices()
    else:
        devices = enumerate_gip_devices()

    if not devices:
        print("No GIP devices found.")
    else:
        for path in devices:
            print(path)