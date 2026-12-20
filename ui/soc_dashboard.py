import streamlit as st
import plotly.graph_objects as go
import pandas as pd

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
        height=95,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        annotations=[dict(text=f"<b>{value}</b>", x=0.5, y=0.5, font=dict(size=14, color="#F8FAFC"), showarrow=False)],
    )
    st.markdown(f"<div style='font-size:11px;color:#94A3B8;letter-spacing:0.06em;font-weight:600'>{title}</div>", unsafe_allow_html=True)
    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})
    st.markdown(f"<div style='text-align:center;font-size:11px;color:{color};margin-top:-10px'>{subtitle}</div>", unsafe_allow_html=True)


def render_soc_overview(findings: list[dict] | None = None):
    """Renders the dark SOC Command Center layout inspired by your reference dashboard."""
    st.markdown("""
    <style>
        .stApp { background-color: #070B14; }
        div[data-testid="stVerticalBlockBorderWrapper"] {
            background: #0F1623;
            border: 1px solid #1E293B;
            border-radius: 10px;
            padding: 12px 14px;
        }
        div[data-testid="stSidebar"] {
            background-color: #0A0F1A;
            border-right: 1px solid #1E293B;
        }
        .soc-title {
            font-size: 13px;
            font-weight: 700;
            letter-spacing: 0.08em;
            color: #F1F5F9;
            margin-bottom: 6px;
        }
        .soc-alert-warn {
            background: rgba(249, 115, 22, 0.12);
            border-left: 3px solid #F97316;
            padding: 8px 10px;
            border-radius: 4px;
            font-size: 12px;
            color: #FDBA74;
            margin-bottom: 6px;
        }
        .soc-alert-ok {
            background: rgba(16, 185, 129, 0.12);
            border-left: 3px solid #10B981;
            padding: 8px 10px;
            border-radius: 4px;
            font-size: 12px;
            color: #6EE7B7;
            margin-bottom: 6px;
        }
    </style>
    """, unsafe_allow_html=True)

    # Sample fallback counts if DB has no scans yet
    total = len(findings) if findings else 8
    high = sum(1 for f in (findings or []) if f.get("severity") == "High") if findings else 2
    medium = sum(1 for f in (findings or []) if f.get("severity") == "Medium") if findings else 2
    low = sum(1 for f in (findings or []) if f.get("severity") == "Low") if findings else 3
    info = sum(1 for f in (findings or []) if f.get("severity") == "Informational") if findings else 1

    # --- ROW 1: KPI RING STRIP ---
    kpi_cols = st.columns(6)
    with kpi_cols[0]:
        with st.container(border=True):
            _ring_kpi("TOTAL FINDINGS", str(total), "Active Alerts", min(100, total * 8), "#F97316")
    with kpi_cols[1]:
        with st.container(border=True):
            _ring_kpi("CRITICAL / HIGH", str(high), "Needs Patch", min(100, high * 20), "#EF4444")
    with kpi_cols[2]:
        with st.container(border=True):
            _ring_kpi("MEDIUM RISK", str(medium), "Review Soon", min(100, medium * 20), "#38BDF8")
    with kpi_cols[3]:
        with st.container(border=True):
            _ring_kpi("LOW RISK", str(low), "Hardening", min(100, low * 15), "#10B981")
    with kpi_cols[4]:
        with st.container(border=True):
            st.markdown("<div style='font-size:11px;color:#94A3B8;font-weight:600'>VPN INTERFACE</div>", unsafe_allow_html=True)
            st.markdown("<div style='font-size:24px;font-weight:800;color:#10B981;margin-top:24px'>tun0 UP</div>", unsafe_allow_html=True)
            st.markdown("<div style='font-size:11px;color:#64748B'>TryHackMe Lab</div>", unsafe_allow_html=True)
    with kpi_cols[5]:
        with st.container(border=True):
            st.markdown("<div style='font-size:11px;color:#94A3B8;font-weight:600'>SECURITY SCORE</div>", unsafe_allow_html=True)
            st.markdown("<div style='font-size:24px;font-weight:800;color:#38BDF8;margin-top:24px'>74 / 100</div>", unsafe_allow_html=True)
            st.markdown("<div style='font-size:11px;color:#10B981'>+6% vs last scan</div>", unsafe_allow_html=True)

    # --- ROW 2: 3 CHARTS ---
    c1, c2, c3 = st.columns([1.2, 1, 1.1])

    with c1:
        with st.container(border=True):
            st.markdown("<div class='soc-title'>FINDINGS BY CATEGORY</div>", unsafe_allow_html=True)
            cats = ["Headers", "HTTP/TLS", "Server Banner", "Open Ports", "Cookies"]
            vals = [5, 2, 1, 2, 1]
            fig = go.Figure(go.Bar(
                x=vals, y=cats, orientation="h",
                marker=dict(color=["#38BDF8", "#0EA5E9", "#0284C7", "#F97316", "#64748B"]),
                text=vals, textposition="outside", textfont=dict(color="#E2E8F0"),
            ))
            fig.update_layout(
                height=240, margin=dict(l=0, r=20, t=10, b=0),
                paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                xaxis=dict(showgrid=True, gridcolor="#1E293B", color="#64748B"),
                yaxis=dict(autorange="reversed", color="#CBD5E1"),
            )
            st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})

    with c2:
        with st.container(border=True):
            st.markdown("<div class='soc-title'>SEVERITY BREAKDOWN</div>", unsafe_allow_html=True)
            fig = go.Figure(go.Pie(
                labels=["High", "Medium", "Low", "Info"],
                values=[high, medium, low, info],
                hole=0.62,
                marker=dict(colors=["#F97316", "#38BDF8", "#10B981", "#64748B"]),
                textfont=dict(color="#F8FAFC"),
            ))
            fig.update_layout(
                height=240, margin=dict(l=0, r=0, t=10, b=0),
                paper_bgcolor="rgba(0,0,0,0)",
                legend=dict(font=dict(color="#CBD5E1", size=11)),
                annotations=[dict(text=f"<b>{total}</b><br>Total", x=0.5, y=0.5, font=dict(size=15, color="#F8FAFC"), showarrow=False)],
            )
            st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})

    with c3:
        with st.container(border=True):
            st.markdown("<div class='soc-title'>SCAN ACTIVITY BY MODULE</div>", unsafe_allow_html=True)
            months = ["S1", "S2", "S3", "S4"]
            fig = go.Figure()
            fig.add_bar(name="Web", x=months, y=[4, 6, 8, total], marker_color="#38BDF8")
            fig.add_bar(name="Nmap", x=months, y=[2, 3, 2, 4], marker_color="#6366F1")
            fig.add_bar(name="Wi-Fi", x=months, y=[1, 2, 1, 2], marker_color="#F97316")
            fig.update_layout(
                barmode="stack", height=240, margin=dict(l=0, r=0, t=10, b=0),
                paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                xaxis=dict(color="#94A3B8"), yaxis=dict(gridcolor="#1E293B", color="#64748B"),
                legend=dict(orientation="h", y=-0.2, font=dict(color="#CBD5E1", size=10)),
            )
            st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})

    # --- ROW 3: TABLE + TREND + ALERTS ---
    b1, b2, b3 = st.columns([1.2, 1.1, 0.9])

    with b1:
        with st.container(border=True):
            st.markdown("<div class='soc-title'>RECENT TARGETS & FINDINGS</div>", unsafe_allow_html=True)
            df = pd.DataFrame([
                {"Target": "localhost:8000", "Risk": "High", "Findings": 8, "Status": "Done"},
                {"Target": "10.10.x.x (THM)", "Risk": "Medium", "Findings": 5, "Status": "Lab"},
                {"Target": "localhost:8501", "Risk": "Low", "Findings": 2, "Status": "Done"},
            ])
            st.dataframe(df, use_container_width=True, hide_index=True, height=180)

    with b2:
        with st.container(border=True):
            st.markdown("<div class='soc-title'>RISK SCORE TREND</div>", unsafe_allow_html=True)
            x = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
            y = [42, 48, 45, 59, 63, 70, 74]
            fig = go.Figure(go.Scatter(
                x=x, y=y, mode="lines+markers",
                line=dict(color="#F97316", width=2.5),
                marker=dict(size=6, color="#38BDF8"),
                fill="tozeroy", fillcolor="rgba(249, 115, 22, 0.12)",
            ))
            fig.update_layout(
                height=180, margin=dict(l=0, r=0, t=10, b=0),
                paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                xaxis=dict(color="#94A3B8"), yaxis=dict(gridcolor="#1E293B", color="#64748B"),
            )
            st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})

    with b3:
        with st.container(border=True):
            st.markdown("<div class='soc-title'>LIVE SOC ALERTS</div>", unsafe_allow_html=True)
            st.markdown("<div class='soc-alert-warn'>⚠ Unencrypted HTTP detected on target</div>", unsafe_allow_html=True)
            st.markdown("<div class='soc-alert-warn'>⚠ Missing HSTS / CSP security headers</div>", unsafe_allow_html=True)
            st.markdown("<div class='soc-alert-ok'>✔ TryHackMe VPN tunnel active (tun0)</div>", unsafe_allow_html=True)