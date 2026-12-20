import os
import requests
import streamlit as st
import pandas as pd
import plotly.graph_objects as go

from backend.database import init_db
from modules.website_security import assess_website
from modules.malware_analysis import analyze_file_bytes
from modules.wifi_security import scan_wifi_passive
from modules.network_monitor import get_listening_ports, get_bandwidth_stats, get_arp_neighbors
from modules.ethical_toolkit import (
    detect_installed_tools,
    run_nmap_safe_scan,
    run_nikto_safe_scan,
    get_zap_baseline_command,
    get_wifi_lab_guidance,
)
from reports.pdf_export import export_pdf_bytes, export_csv, export_json

# ---------------------------------------------------------------------------
# Page Config & Dark SOC Styling
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="CyberGuard AI | SOC Command Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""
<style>
    .stApp { background-color: #070B14; color: #E2E8F0; }
    div[data-testid="stSidebar"] {
        background-color: #0A0F1A;
        border-right: 1px solid #1E293B;
    }
    div[data-testid="stVerticalBlockBorderWrapper"] {
        background: #0F1623;
        border: 1px solid #1E293B;
        border-radius: 10px;
        padding: 12px 14px;
    }
    div[data-testid="stMetric"] {
        background: #0F1623;
        border: 1px solid #1E293B;
        border-radius: 10px;
        padding: 14px 16px;
    }
    div[data-testid="stMetricLabel"] { color: #94A3B8 !important; font-size: 0.8rem !important; }
    div[data-testid="stMetricValue"] { color: #F8FAFC !important; font-weight: 700 !important; }
    button[data-baseweb="tab"] {
        padding: 10px 14px;
        font-weight: 600;
        color: #94A3B8;
    }
    button[data-baseweb="tab"][aria-selected="true"] {
        color: #F97316 !important;
        border-bottom-color: #F97316 !important;
    }
    .soc-title {
        font-size: 12px;
        font-weight: 700;
        letter-spacing: 0.08em;
        color: #F1F5F9;
        margin-bottom: 6px;
        text-transform: uppercase;
    }
    .soc-alert-warn {
        background: rgba(249, 115, 22, 0.12);
        border-left: 3px solid #F97316;
        padding: 8px 10px;
        border-radius: 4px;
        font-size: 12px;
        color: #FDBA74;
        margin-bottom: 8px;
    }
    .soc-alert-ok {
        background: rgba(16, 185, 129, 0.12);
        border-left: 3px solid #10B981;
        padding: 8px 10px;
        border-radius: 4px;
        font-size: 12px;
        color: #6EE7B7;
        margin-bottom: 8px;
    }
    #MainMenu { visibility: hidden; }
    footer { visibility: hidden; }
</style>
""", unsafe_allow_html=True)

init_db()

if "findings" not in st.session_state:
    st.session_state["findings"] = []
if "cg_chat" not in st.session_state:
    st.session_state["cg_chat"] = [
        {
            "role": "assistant",
            "content": (
                "Welcome to **CyberGuard AI Copilot**. Ask me to explain a finding, "
                "suggest remediation steps, or generate safe TryHackMe lab commands."
            ),
        }
    ]

# ---------------------------------------------------------------------------
# Helper Functions (KPI Rings + AI Engine)
# ---------------------------------------------------------------------------
def _ring_kpi(title: str, value: str, subtitle: str, pct: int, color: str):
    fig = go.Figure(go.Pie(
        values=[pct, max(0, 100 - pct)],
        hole=0.76,
        sort=False,
        direction="clockwise",
        textinfo="none",
        marker=dict(colors=[color, "#1E293B"]),
        hoverinfo="none",
    ))
    fig.update_layout(
        showlegend=False,
        margin=dict(l=0, r=0, t=0, b=0),
        height=92,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        annotations=[dict(text=f"<b>{value}</b>", x=0.5, y=0.5, font=dict(size=14, color="#F8FAFC"), showarrow=False)],
    )
    st.markdown(f"<div style='font-size:11px;color:#94A3B8;letter-spacing:0.06em;font-weight:600'>{title}</div>", unsafe_allow_html=True)
    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})
    st.markdown(f"<div style='text-align:center;font-size:11px;color:{color};margin-top:-10px'>{subtitle}</div>", unsafe_allow_html=True)


def _ask_ollama(prompt: str, model: str = "qwen3.5:4b") -> str | None:
    try:
        r = requests.post(
            "http://localhost:11434/api/generate",
            json={"model": model, "prompt": prompt, "stream": False},
            timeout=25,
        )
        if r.ok:
            return r.json().get("response", "").strip()
    except Exception:
        return None
    return None


def _ask_gemini(prompt: str) -> str | None:
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        return None
    try:
        r = requests.post(
            f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={api_key}",
            json={"contents": [{"parts": [{"text": prompt}]}]},
            timeout=20,
        )
        if r.ok:
            return r.json()["candidates"][0]["content"]["parts"][0]["text"].strip()
    except Exception:
        return None
    return None


def _fallback_ai_answer(user_msg: str) -> str:
    q = user_msg.lower()
    if "nmap" in q:
        return (
            "**Safe Nmap lab scan:**\n"
            "```bash\nnmap -sV --version-light -F <TARGET_IP>\n```\n"
            "Run this against your TryHackMe lab IP or `127.0.0.1` to identify open ports and service versions."
        )
    if "nikto" in q:
        return (
            "**Safe Nikto web check:**\n"
            "```bash\nnikto -h http://<TARGET_IP> -maxtime 60\n```\n"
            "Checks for default files, outdated server banners, and common misconfigurations."
        )
    if any(k in q for k in ("header", "hsts", "csp", "x-frame")):
        return (
            "Missing security headers (**HSTS**, **CSP**, **X-Frame-Options**, **X-Content-Type-Options**) "
            "leave sites exposed to clickjacking, MIME-sniffing, and protocol downgrade attacks. "
            "Add them in your reverse proxy (Nginx/Apache) or backend middleware."
        )
    if "wifi" in q or "wi-fi" in q:
        return (
            "In Kali WSL 2, built-in laptop Wi-Fi adapters aren't passed straight through. "
            "Use `netsh wlan show networks mode=bssid` in Windows PowerShell for passive checks, "
            "or attach a monitor-mode USB Wi-Fi adapter via `usbipd-win` for authorized lab auditing."
        )
    return (
        "Running in **offline rule-based mode**. Start **Ollama** (`ollama serve`) or set `GEMINI_API_KEY` "
        "for full live AI answers. You can currently ask me about `nmap`, `nikto`, `headers`, or `wifi`."
    )


# ---------------------------------------------------------------------------
# Sidebar (SOC Status & Quick Actions)
# ---------------------------------------------------------------------------
with st.sidebar:
    st.markdown("## 🛡️ CyberGuard AI")
    st.caption("SOC Auditing & Ethical Lab Command Center")
    st.divider()
    findings_count = len(st.session_state["findings"])
    st.success("Dashboard: Online")
    st.info(f"Stored Findings: {findings_count}")
    ai_status = "Gemini API" if os.getenv("GEMINI_API_KEY") else "Ollama / Offline Rules"
    st.caption(f"AI Copilot Engine: **{ai_status}**")
    st.divider()
    if st.button("Clear Findings", use_container_width=True):
        st.session_state["findings"] = []
        st.rerun()
    if st.button("Clear AI Chat History", use_container_width=True):
        st.session_state["cg_chat"] = [
            {
                "role": "assistant",
                "content": "Chat cleared. How can I help with your authorized security audit?",
            }
        ]
        st.rerun()

# ---------------------------------------------------------------------------
# Header & Tabs
# ---------------------------------------------------------------------------
st.title("🛡️ CyberGuard AI")
st.caption("Unified Defensive Cybersecurity Assessment, Ethical Auditing & Monitoring Platform")

tabs = st.tabs([
    "Executive Overview",
    "AI Copilot",
    "Website Security",
    "Wi-Fi Security",
    "Malware Analysis",
    "Network Monitoring",
    "Reports",
    "Ethical Hacking Toolkit",
])

# 1. Executive Overview (SOC Command Center)
with tabs[0]:
    findings = st.session_state["findings"]
    total = len(findings)
    critical = sum(1 for f in findings if f.get("severity") == "Critical")
    high = sum(1 for f in findings if f.get("severity") == "High")
    medium = sum(1 for f in findings if f.get("severity") == "Medium")
    low = sum(1 for f in findings if f.get("severity") == "Low")
    info = sum(1 for f in findings if f.get("severity") == "Informational")

    # Security Score (100 minus weighted deductions)
    sec_score = max(15, 100 - (critical * 18 + high * 10 + medium * 5 + low * 2)) if total else 100

    # Row 1: KPI Ring Strip
    k1, k2, k3, k4, k5, k6 = st.columns(6)
    with k1:
        with st.container(border=True):
            _ring_kpi("TOTAL FINDINGS", str(total), "Active Alerts", min(100, total * 8), "#F97316")
    with k2:
        with st.container(border=True):
            _ring_kpi("CRITICAL / HIGH", str(critical + high), "Needs Patch", min(100, (critical + high) * 20), "#EF4444")
    with k3:
        with st.container(border=True):
            _ring_kpi("MEDIUM RISK", str(medium), "Review Soon", min(100, medium * 20), "#38BDF8")
    with k4:
        with st.container(border=True):
            _ring_kpi("LOW / INFO", str(low + info), "Hardening", min(100, (low + info) * 15), "#10B981")
    with k5:
        with st.container(border=True):
            st.markdown("<div style='font-size:11px;color:#94A3B8;font-weight:600'>LAB VPN</div>", unsafe_allow_html=True)
            st.markdown("<div style='font-size:22px;font-weight:800;color:#10B981;margin-top:26px'>tun0 READY</div>", unsafe_allow_html=True)
            st.markdown("<div style='font-size:11px;color:#64748B'>TryHackMe / Local</div>", unsafe_allow_html=True)
    with k6:
        with st.container(border=True):
            st.markdown("<div style='font-size:11px;color:#94A3B8;font-weight:600'>SECURITY SCORE</div>", unsafe_allow_html=True)
            st.markdown(f"<div style='font-size:24px;font-weight:800;color:#38BDF8;margin-top:24px'>{sec_score} / 100</div>", unsafe_allow_html=True)
            st.markdown("<div style='font-size:11px;color:#10B981'>Live Calculation</div>", unsafe_allow_html=True)

    # Row 2: 3 Charts
    c1, c2, c3 = st.columns([1.2, 1, 1.1])
    with c1:
        with st.container(border=True):
            st.markdown("<div class='soc-title'>Findings by Category</div>", unsafe_allow_html=True)
            if findings:
                cat_counts = pd.Series([f.get("category", "General") for f in findings]).value_counts().head(6)
                cats, vals = list(cat_counts.index), list(cat_counts.values)
            else:
                cats, vals = ["Headers", "HTTP/TLS", "Server Banner", "Open Ports", "Cookies"], [0, 0, 0, 0, 0]
            fig_bar = go.Figure(go.Bar(
                x=vals, y=cats, orientation="h",
                marker=dict(color="#38BDF8"),
                text=vals, textposition="outside", textfont=dict(color="#E2E8F0"),
            ))
            fig_bar.update_layout(
                height=240, margin=dict(l=0, r=20, t=10, b=0),
                paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                xaxis=dict(showgrid=True, gridcolor="#1E293B", color="#64748B"),
                yaxis=dict(autorange="reversed", color="#CBD5E1"),
            )
            st.plotly_chart(fig_bar, use_container_width=True, config={"displayModeBar": False})

    with c2:
        with st.container(border=True):
            st.markdown("<div class='soc-title'>Severity Breakdown</div>", unsafe_allow_html=True)
            d_vals = [critical, high, medium, low, info] if total else [1]
            d_labels = ["Critical", "High", "Medium", "Low", "Info"] if total else ["No Scans"]
            d_colors = ["#EF4444", "#F97316", "#38BDF8", "#10B981", "#64748B"] if total else ["#1E293B"]
            fig_pie = go.Figure(go.Pie(
                labels=d_labels, values=d_vals, hole=0.62,
                marker=dict(colors=d_colors), textfont=dict(color="#F8FAFC"),
            ))
            fig_pie.update_layout(
                height=240, margin=dict(l=0, r=0, t=10, b=0),
                paper_bgcolor="rgba(0,0,0,0)",
                legend=dict(font=dict(color="#CBD5E1", size=11)),
                annotations=[dict(text=f"<b>{total}</b><br>Total", x=0.5, y=0.5, font=dict(size=15, color="#F8FAFC"), showarrow=False)],
            )
            st.plotly_chart(fig_pie, use_container_width=True, config={"displayModeBar": False})

    with c3:
        with st.container(border=True):
            st.markdown("<div class='soc-title'>Module Activity Snapshot</div>", unsafe_allow_html=True)
            stages = ["S1", "S2", "S3", "Current"]
            fig_stack = go.Figure()
            fig_stack.add_bar(name="Web", x=stages, y=[0, 0, 0, total], marker_color="#38BDF8")
            fig_stack.add_bar(name="Nmap", x=stages, y=[0, 0, 0, sum(1 for f in findings if "port" in f.get("title", "").lower())], marker_color="#6366F1")
            fig_stack.add_bar(name="High", x=stages, y=[0, 0, 0, high + critical], marker_color="#F97316")
            fig_stack.update_layout(
                barmode="stack", height=240, margin=dict(l=0, r=0, t=10, b=0),
                paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                xaxis=dict(color="#94A3B8"), yaxis=dict(gridcolor="#1E293B", color="#64748B"),
                legend=dict(orientation="h", y=-0.2, font=dict(color="#CBD5E1", size=10)),
            )
            st.plotly_chart(fig_stack, use_container_width=True, config={"displayModeBar": False})

    # Row 3: Findings Table + Trend + Live Alerts
    b1, b2, b3 = st.columns([1.4, 1, 0.9])
    with b1:
        with st.container(border=True):
            st.markdown("<div class='soc-title'>Detected Findings Table</div>", unsafe_allow_html=True)
            if findings:
                df = pd.DataFrame(findings)[["severity", "title", "category", "target"]]
                st.dataframe(df, use_container_width=True, hide_index=True, height=200)
            else:
                st.info("Run a Website Security or Nmap assessment to populate live vulnerability metrics.")

    with b2:
        with st.container(border=True):
            st.markdown("<div class='soc-title'>Security Posture Trend</div>", unsafe_allow_html=True)
            fig_line = go.Figure(go.Scatter(
                x=["T-3", "T-2", "T-1", "Now"],
                y=[100, 100, 100, sec_score],
                mode="lines+markers",
                line=dict(color="#F97316", width=2.5),
                marker=dict(size=7, color="#38BDF8"),
                fill="tozeroy", fillcolor="rgba(249, 115, 22, 0.12)",
            ))
            fig_line.update_layout(
                height=200, margin=dict(l=0, r=0, t=10, b=0),
                paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                xaxis=dict(color="#94A3B8"), yaxis=dict(range=[0, 105], gridcolor="#1E293B", color="#64748B"),
            )
            st.plotly_chart(fig_line, use_container_width=True, config={"displayModeBar": False})

    with b3:
        with st.container(border=True):
            st.markdown("<div class='soc-title'>Live SOC Alerts</div>", unsafe_allow_html=True)
            if critical + high > 0:
                st.markdown(f"<div class='soc-alert-warn'>⚠ {critical + high} Critical/High findings require remediation</div>", unsafe_allow_html=True)
            if medium > 0:
                st.markdown(f"<div class='soc-alert-warn'>⚠ {medium} Medium misconfigurations detected</div>", unsafe_allow_html=True)
            if total == 0:
                st.markdown("<div class='soc-alert-ok'>✔ No active findings yet — ready to scan</div>", unsafe_allow_html=True)
            st.markdown("<div class='soc-alert-ok'>✔ Authorized Lab Mode Enforced</div>", unsafe_allow_html=True)

# 2. AI Copilot (Chatbot)
with tabs[1]:
    st.subheader("🤖 CyberGuard AI Copilot")
    st.caption("Ask about scan findings, remediation steps, OWASP Top 10, or safe TryHackMe lab commands.")

    qcols = st.columns(4)
    quick_prompts = [
        ("Explain HSTS & CSP", "How do I fix missing HSTS and CSP headers?"),
        ("Safe Nmap Command", "Give me a safe nmap command for TryHackMe"),
        ("Nikto Web Check", "How do I run nikto on an authorized lab?"),
        ("Wi-Fi Audit Steps", "How can I audit my own Wi-Fi network?"),
    ]
    queued = None
    for col, (label, qtext) in zip(qcols, quick_prompts):
        if col.button(label, use_container_width=True):
            queued = qtext

    for msg in st.session_state["cg_chat"]:
        with st.chat_message(msg["role"]):
            st.markdown(msg["content"])

    user_input = st.chat_input("Ask CyberGuard AI anything about your scans or lab...")
    prompt = queued or user_input

    if prompt:
        st.session_state["cg_chat"].append({"role": "user", "content": prompt})
        with st.chat_message("user"):
            st.markdown(prompt)

        system_prompt = (
            "You are CyberGuard AI, a concise defensive cybersecurity and ethical hacking lab assistant. "
            "Focus strictly on authorized labs (TryHackMe, localhost, owned systems), remediation, and safe commands.\n\n"
            f"User: {prompt}"
        )
        with st.chat_message("assistant"):
            with st.spinner("Analyzing..."):
                reply = _ask_gemini(system_prompt) or _ask_ollama(system_prompt) or _fallback_ai_answer(prompt)
            st.markdown(reply)
        st.session_state["cg_chat"].append({"role": "assistant", "content": reply})

# 3. Website Security
with tabs[2]:
    st.subheader("Authorized Website Security Assessment")
    url = st.text_input("Target URL (owned/authorized lab only)", "http://localhost:8000")
    authorized = st.checkbox("I confirm I own or have explicit written authorization to assess this target.")
    if st.button("Run Passive Assessment", type="primary"):
        if not authorized:
            st.error("Please confirm authorization before running the assessment.")
        else:
            with st.spinner("Inspecting HTTP headers, cookies, and TLS configuration..."):
                try:
                    res = assess_website(url, authorized=True)
                    st.session_state["findings"].extend(res["findings"])
                    st.success(f"Completed (Scan ID: {res['scan_id']}) — {len(res['findings'])} findings detected.")
                    for f in res["findings"]:
                        with st.expander(f"[{f['severity']}] {f['title']}"):
                            st.write(f"**Category:** {f['category']}")
                            st.write(f"**Description:** {f['description']}")
                            st.write(f"**Remediation:** {f['remediation']}")
                            st.json(f["evidence"])
                except Exception as exc:
                    st.error(str(exc))

# 4. Wi-Fi Security
with tabs[3]:
    st.subheader("Passive Wi-Fi Configuration Audit")
    if st.button("Check Wireless Environment"):
        wifi_res = scan_wifi_passive()
        if not wifi_res["available"]:
            st.warning(wifi_res["message"])
        else:
            st.success(f"Detected via {wifi_res['source']}")
            if wifi_res["networks"]:
                st.dataframe(pd.DataFrame(wifi_res["networks"]), use_container_width=True)
            else:
                st.code(wifi_res.get("raw_output", ""))

# 5. Malware Static Analysis
with tabs[4]:
    st.subheader("Static Malware Analysis (Never Executes Files)")
    uploaded = st.file_uploader("Upload a suspicious file or EICAR test sample")
    if uploaded is not None:
        try:
            report = analyze_file_bytes(uploaded.name, uploaded.read())
            st.json(report)
        except Exception as exc:
            st.error(str(exc))

# 6. Network Monitoring
with tabs[5]:
    st.subheader("Local Network & Port Monitoring")
    bw = get_bandwidth_stats()
    b1, b2 = st.columns(2)
    b1.metric("Uploaded (MB)", bw["bytes_sent_mb"])
    b2.metric("Downloaded (MB)", bw["bytes_recv_mb"])
    st.write("**Listening Ports**")
    st.dataframe(pd.DataFrame(get_listening_ports()), use_container_width=True)
    st.write("**ARP Neighbors**")
    st.code("\n".join(get_arp_neighbors()) or "No ARP entries found.")

# 7. Reports
with tabs[6]:
    st.subheader("Export Security Assessment Reports")
    findings = st.session_state["findings"]
    if findings:
        st.download_button(
            "Download PDF Report",
            data=export_pdf_bytes("Security Assessment Report", findings),
            file_name="cyberguard_report.pdf",
            mime="application/pdf",
        )
        st.download_button(
            "Download CSV Report",
            data=export_csv(findings),
            file_name="cyberguard_report.csv",
            mime="text/csv",
        )
        st.download_button(
            "Download JSON Report",
            data=export_json(findings),
            file_name="cyberguard_report.json",
            mime="application/json",
        )
    else:
        st.info("No findings available to export yet.")

# 8. Ethical Hacking Toolkit
with tabs[7]:
    st.subheader("Authorized Ethical Hacking Toolkit (Website & Wi-Fi)")
    st.caption("For owned systems and authorized laboratory environments only.")

    with st.expander("Installed Kali Tools Status", expanded=True):
        tools = detect_installed_tools()
        rows = [
            {"Tool": k, "Status": "Installed" if v["installed"] else "Missing", "Path": v["path"]}
            for k, v in tools.items()
        ]
        st.dataframe(pd.DataFrame(rows), use_container_width=True)

    st.markdown("### Website & Network Discovery")
    eth_target = st.text_input("Authorized Target (IP or URL)", "127.0.0.1")
    eth_auth = st.checkbox("I confirm explicit authorization to scan this target.", key="eth_auth")

    col1, col2 = st.columns(2)
    with col1:
        if st.button("Run Safe Nmap Scan"):
            if not eth_auth:
                st.error("Confirm authorization first.")
            else:
                with st.spinner("Running Nmap -sV --version-light -F ..."):
                    res = run_nmap_safe_scan(eth_target, authorized=True)
                    if not res["available"]:
                        st.warning(res["message"])
                    else:
                        st.session_state["findings"].extend(res["findings"])
                        st.code(res["output"])
    with col2:
        if st.button("Run Safe Nikto Check"):
            if not eth_auth:
                st.error("Confirm authorization first.")
            else:
                with st.spinner("Running Nikto configuration check..."):
                    res = run_nikto_safe_scan(eth_target, authorized=True)
                    if not res["available"]:
                        st.warning(res["message"])
                    else:
                        st.code(res["output"])

    st.info(f"**OWASP ZAP Passive Baseline (Docker):** `{get_zap_baseline_command(eth_target)}`")

    st.markdown("### Wi-Fi Auditing Lab Reference")
    st.dataframe(pd.DataFrame(get_wifi_lab_guidance()), use_container_width=True)