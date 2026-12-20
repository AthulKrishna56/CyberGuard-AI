import csv
import io
import json
from typing import List, Dict, Any
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas


def export_json(findings: List[Dict[str, Any]]) -> str:
    return json.dumps({"tool": "CyberGuard AI", "findings": findings}, indent=2)


def export_csv(findings: List[Dict[str, Any]]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(
        buf, fieldnames=["title", "severity", "category", "target", "description", "remediation"]
    )
    writer.writeheader()
    for f in findings:
        writer.writerow({k: f.get(k, "") for k in writer.fieldnames})
    return buf.getvalue()


def export_pdf_bytes(title: str, findings: List[Dict[str, Any]]) -> bytes:
    """Generate a clean executive PDF report in memory."""
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=letter)
    width, height = letter
    y = height - 50

    c.setFont("Helvetica-Bold", 16)
    c.drawString(50, y, f"CyberGuard AI - {title}")
    y -= 24
    c.setFont("Helvetica", 10)
    c.drawString(50, y, f"Total Findings: {len(findings)}")
    y -= 24

    for idx, f in enumerate(findings, start=1):
        if y < 90:
            c.showPage()
            y = height - 50
        c.setFont("Helvetica-Bold", 11)
        c.drawString(50, y, f"{idx}. [{f.get('severity', 'Info')}] {f.get('title', 'Finding')}")
        y -= 14
        c.setFont("Helvetica", 9)
        c.drawString(60, y, f"Target: {f.get('target', 'N/A')} | Category: {f.get('category', 'N/A')}")
        y -= 12
        c.drawString(60, y, f"Remediation: {str(f.get('remediation', ''))[:105]}")
        y -= 20

    c.save()
    return buf.getvalue()