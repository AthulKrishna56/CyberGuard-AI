import platform
import shutil
import subprocess
from typing import Dict, Any, List


def classify_encryption(security: str) -> str:
    s = (security or "").upper()
    if "OPEN" in s or not s.strip() or s == "--":
        return "Critical"
    if "WEP" in s:
        return "Critical"
    if "WPA3" in s:
        return "Secure"
    if "WPA2" in s:
        return "Secure"
    if "WPA" in s:
        return "Medium"
    return "Informational"


def scan_wifi_passive() -> Dict[str, Any]:
    """Passively audit nearby Wi-Fi configurations if wireless hardware is exposed."""
    os_name = platform.system().lower()
    networks: List[Dict[str, Any]] = []

    if os_name == "windows" and shutil.which("netsh"):
        cmd = ["netsh", "wlan", "show", "networks", "mode=bssid"]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        return {"available": True, "source": "netsh", "raw_output": res.stdout[:4000], "networks": networks}

    if shutil.which("nmcli"):
        res = subprocess.run(
            ["nmcli", "-t", "-f", "SSID,BSSID,CHAN,SIGNAL,SECURITY", "dev", "wifi", "list"],
            capture_output=True, text=True, timeout=10,
        )
        if res.returncode == 0 and res.stdout.strip():
            for line in res.stdout.strip().splitlines():
                parts = line.split(":")
                if len(parts) >= 5:
                    sec = parts[-1]
                    networks.append({
                        "ssid": parts[0] or "<Hidden>",
                        "channel": parts[-3],
                        "signal": parts[-2],
                        "security": sec,
                        "risk_level": classify_encryption(sec),
                    })
            return {"available": True, "source": "nmcli", "networks": networks}

    return {
        "available": False,
        "source": "none",
        "message": (
            "No physical Wi-Fi adapter is exposed to this WSL 2 environment. "
            "Run CyberGuard AI on native Windows 11 PowerShell to use netsh, "
            "or attach a USB wireless adapter via usbipd-win."
        ),
        "networks": [],
    }