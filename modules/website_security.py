import socket
import ssl
from urllib.parse import urlparse
from datetime import datetime
from typing import Dict, List, Any
import requests
from modules.vulnerability_engine import normalize_finding, save_scan_with_findings

REQUIRED_HEADERS = {
    "Strict-Transport-Security": (
        "High", "A05:2021 - Security Misconfiguration",
        "HSTS is missing, allowing potential SSL stripping or downgrade attacks.",
        "Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
    ),
    "Content-Security-Policy": (
        "Medium", "A05:2021 - Security Misconfiguration",
        "CSP header is missing, reducing defense-in-depth against XSS and data injection.",
        "Define a restrictive Content-Security-Policy allowing only trusted script/style sources.",
    ),
    "X-Frame-Options": (
        "Medium", "A05:2021 - Security Misconfiguration",
        "X-Frame-Options is missing, which may allow clickjacking inside iframes.",
        "Set X-Frame-Options: DENY or SAMEORIGIN (or frame-ancestors in CSP).",
    ),
    "X-Content-Type-Options": (
        "Low", "A05:2021 - Security Misconfiguration",
        "X-Content-Type-Options is missing, allowing browsers to MIME-sniff responses.",
        "Set X-Content-Type-Options: nosniff",
    ),
    "Referrer-Policy": (
        "Low", "A01:2021 - Broken Access Control",
        "Referrer-Policy is missing; full URLs may leak in Referer headers.",
        "Set Referrer-Policy: strict-origin-when-cross-origin",
    ),
    "Permissions-Policy": (
        "Informational", "A05:2021 - Security Misconfiguration",
        "Permissions-Policy is not configured to restrict browser APIs (camera, mic, geolocation).",
        "Set a restrictive Permissions-Policy header tailored to your application.",
    ),
}


def inspect_ssl_certificate(hostname: str, port: int = 443) -> List[Dict[str, Any]]:
    """Inspect TLS certificate validity and expiration without modifying the target."""
    findings = []
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
                days_left = (not_after - datetime.utcnow()).days
                if days_left < 0:
                    findings.append(normalize_finding(
                        module="Website Security", target=f"https://{hostname}",
                        title="Expired SSL/TLS Certificate", severity="Critical",
                        category="A02:2021 - Cryptographic Failures",
                        description=f"Certificate expired {abs(days_left)} days ago.",
                        evidence={"notAfter": cert["notAfter"], "protocol": ssock.version()},
                        remediation="Renew and install a valid TLS certificate (e.g., via Let's Encrypt).",
                        confidence="High",
                    ))
                elif days_left < 30:
                    findings.append(normalize_finding(
                        module="Website Security", target=f"https://{hostname}",
                        title="SSL/TLS Certificate Expiring Soon", severity="Medium",
                        category="A02:2021 - Cryptographic Failures",
                        description=f"Certificate expires in {days_left} days.",
                        evidence={"notAfter": cert["notAfter"], "days_left": days_left},
                        remediation="Schedule certificate renewal before expiration.",
                        confidence="High",
                    ))
    except ssl.SSLCertVerificationError as exc:
        findings.append(normalize_finding(
            module="Website Security", target=f"https://{hostname}",
            title="SSL/TLS Certificate Verification Failed", severity="High",
            category="A02:2021 - Cryptographic Failures",
            description="The server certificate could not be verified against trusted CAs.",
            evidence={"error": str(exc)},
            remediation="Use a CA-signed certificate matching the domain hostname.",
            confidence="High",
        ))
    except Exception as exc:
        findings.append(normalize_finding(
            module="Website Security", target=f"https://{hostname}",
            title="HTTPS/TLS Connection Unavailable", severity="High",
            category="A02:2021 - Cryptographic Failures",
            description="Could not establish a TLS handshake on port 443.",
            evidence={"error": str(exc)},
            remediation="Ensure HTTPS (TLS 1.2/1.3) is enabled and reachable on port 443.",
            confidence="Medium",
        ))
    return findings


def assess_website(url: str, authorized: bool = False) -> Dict[str, Any]:
    """Run a passive, non-destructive HTTP/TLS security assessment on an authorized URL."""
    if not authorized:
        raise PermissionError("Explicit authorization confirmation is required before scanning.")

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)
    hostname = parsed.hostname or url
    findings: List[Dict[str, Any]] = []

    if parsed.scheme == "http":
        findings.append(normalize_finding(
            module="Website Security", target=url,
            title="Unencrypted HTTP Scheme Requested", severity="High",
            category="A02:2021 - Cryptographic Failures",
            description="Site accessed over plaintext HTTP instead of HTTPS.",
            evidence={"scheme": parsed.scheme},
            remediation="Enforce HTTPS and configure a permanent 301 redirect from HTTP to HTTPS.",
            confidence="High",
        ))

    try:
        resp = requests.get(
            url, timeout=8, allow_redirects=True,
            headers={"User-Agent": "CyberGuardAI-Defensive/1.0"},
        )
        headers = {k.title(): v for k, v in resp.headers.items()}

        for header, (sev, cat, desc, rem) in REQUIRED_HEADERS.items():
            if header not in headers:
                findings.append(normalize_finding(
                    module="Website Security", target=resp.url,
                    title=f"Missing Security Header: {header}", severity=sev,
                    category=cat, description=desc,
                    evidence={"checked_header": header, "status_code": resp.status_code},
                    remediation=rem, confidence="High",
                ))

        if "Server" in headers and any(ch.isdigit() for ch in headers["Server"]):
            findings.append(normalize_finding(
                module="Website Security", target=resp.url,
                title="Server Version Information Disclosure", severity="Low",
                category="A05:2021 - Security Misconfiguration",
                description="The Server header reveals software/version details.",
                evidence={"Server": headers["Server"]},
                remediation="Configure web server to suppress version tokens (e.g., server_tokens off in Nginx).",
                confidence="High",
            ))

        set_cookie = resp.headers.get("Set-Cookie", "")
        if set_cookie:
            lower = set_cookie.lower()
            if "httponly" not in lower or "secure" not in lower:
                findings.append(normalize_finding(
                    module="Website Security", target=resp.url,
                    title="Insecure Cookie Attributes", severity="Medium",
                    category="A07:2021 - Identification and Authentication Failures",
                    description="Cookies may lack HttpOnly and/or Secure flags.",
                    evidence={"set_cookie_preview": set_cookie[:120]},
                    remediation="Set Secure, HttpOnly, and SameSite=Lax/Strict on all session cookies.",
                    confidence="Medium",
                ))

        if resp.url.startswith("https://"):
            findings.extend(inspect_ssl_certificate(urlparse(resp.url).hostname or hostname))

        scan_id = save_scan_with_findings("Website Security", resp.url, findings)
        return {"scan_id": scan_id, "target": resp.url, "status_code": resp.status_code, "findings": findings}

    except requests.RequestException as exc:
        raise RuntimeError(f"Failed to reach {url}: {exc}") from exc