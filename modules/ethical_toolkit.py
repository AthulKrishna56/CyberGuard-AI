import shutil
import subprocess
from typing import Dict, Any, List
from modules.vulnerability_engine import normalize_finding, save_scan_with_findings

WEBSITE_TOOLS = ["nmap", "nikto", "zaproxy", "docker"]
WIFI_TOOLS = ["nmcli", "iw", "kismet", "aircrack-ng", "wifite", "tshark", "wireshark"]


def detect_installed_tools() -> Dict[str, Dict[str, Any]]:
    """Check availability and paths of Kali Linux ethical hacking tools."""
    status: Dict[str, Dict[str, Any]] = {}
    for tool in WEBSITE_TOOLS + WIFI_TOOLS:
        path = shutil.which(tool)
        status[tool] = {
            "installed": path is not None,
            "path": path or "Not installed",
        }
    return status


def run_nmap_safe_scan(target: str, authorized: bool = False) -> Dict[str, Any]:
    """Run a safe Nmap service/version discovery scan (-sV --version-light -F) on an authorized target."""
    if not authorized:
        raise PermissionError("Authorization confirmation is required before running Nmap.")
    if not shutil.which("nmap"):
        return {
            "available": False,
            "message": "Nmap is not installed. Install with: sudo apt update && sudo apt install -y nmap",
            "output": "",
            "findings": [],
        }

    cmd = ["nmap", "-sV", "--version-light", "-F", target]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        output = res.stdout or res.stderr
        findings: List[Dict[str, Any]] = []

        for line in output.splitlines():
            if "/tcp" in line and "open" in line:
                parts = line.split()
                port_proto = parts[0]
                service = parts[2] if len(parts) > 2 else "unknown"
                version = " ".join(parts[3:]) if len(parts) > 3 else "unspecified"
                findings.append(
                    normalize_finding(
                        module="Ethical Toolkit (Nmap)",
                        target=target,
                        title=f"Open Port Detected: {port_proto} ({service})",
                        severity="Informational",
                        category="Network Exposure",
                        description=f"Service '{service}' ({version}) is reachable on {port_proto}.",
                        evidence={"raw_line": line.strip(), "command": " ".join(cmd)},
                        remediation="Verify whether this port needs to be exposed; restrict access with a firewall if unnecessary.",
                        confidence="High",
                    )
                )

        if findings:
            save_scan_with_findings("Ethical Toolkit (Nmap)", target, findings)

        return {"available": True, "command": " ".join(cmd), "output": output, "findings": findings}
    except subprocess.TimeoutExpired:
        return {"available": True, "output": "Nmap scan timed out after 120 seconds.", "findings": []}


def run_nikto_safe_scan(target_url: str, authorized: bool = False) -> Dict[str, Any]:
    """Run a non-destructive Nikto web server configuration check on an authorized URL."""
    if not authorized:
        raise PermissionError("Authorization confirmation is required before running Nikto.")
    if not shutil.which("nikto"):
        return {
            "available": False,
            "message": "Nikto is not installed. Install with: sudo apt update && sudo apt install -y nikto",
            "output": "",
        }

    cmd = ["nikto", "-h", target_url, "-Tuning", "123", "-maxtime", "60"]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
        return {"available": True, "command": " ".join(cmd), "output": res.stdout or res.stderr}
    except subprocess.TimeoutExpired:
        return {"available": True, "output": "Nikto scan reached the 60s time cap."}


def get_zap_baseline_command(target_url: str) -> str:
    """Return the safe, passive OWASP ZAP Docker baseline scan command."""
    return f"docker run -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t {target_url}"


def get_wifi_lab_guidance() -> List[Dict[str, str]]:
    """Defensive/educational workflow reference for Kali Wi-Fi auditing tools."""
    return [
        {
            "tool": "nmcli / iw",
            "purpose": "Passive wireless interface inspection and nearby SSID/encryption listing.",
            "safe_command": "nmcli -f SSID,BSSID,CHAN,SIGNAL,SECURITY dev wifi list",
        },
        {
            "tool": "Kismet",
            "purpose": "Passive wireless network discovery and logging (no active attacks).",
            "safe_command": "kismet  # Requires a monitor-mode USB Wi-Fi adapter passed into WSL 2",
        },
        {
            "tool": "Wireshark / Tshark",
            "purpose": "Authorized wireless/network traffic inspection and protocol analysis.",
            "safe_command": "tshark -D  # Lists available capture interfaces",
        },
        {
            "tool": "Aircrack-ng / Wifite",
            "purpose": "Educational documentation & authorized lab auditing only.",
            "safe_command": "No automated cracking/deauth executed by CyberGuard AI.",
        },
    ]