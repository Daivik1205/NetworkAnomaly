"""Dark SOC theme: colors, Plotly template and injected CSS."""
from __future__ import annotations

import plotly.graph_objects as go
import plotly.io as pio

# Palette
BG = "#0a0e17"
PANEL = "#111726"
PANEL_2 = "#161d2e"
BORDER = "#1f2a3f"
TEXT = "#e6edf3"
MUTED = "#8b97a8"
ACCENT = "#00e5ff"      # cyber cyan
GREEN = "#27d980"
TEAL = "#2ee6c5"
ORANGE = "#ffae42"
RED = "#ff4d5e"
PURPLE = "#a06bff"

RISK_COLORS = {
    "Normal": GREEN,
    "Low Risk": TEAL,
    "Suspicious": ORANGE,
    "High Risk": "#ff7a45",
    "Critical": RED,
}

ACTION_COLORS = {
    "ALLOW": GREEN,
    "MONITOR": TEAL,
    "THROTTLE": ORANGE,
    "AGGRESSIVE_THROTTLE": "#ff7a45",
    "TEMP_BLOCK": RED,
    "PERMANENT_BLOCK": "#c81d35",
}

ATTACK_COLORS = {
    "Normal Traffic": GREEN,
    "SQL Injection": RED,
    "Cross-Site Scripting": "#ff6b9d",
    "Directory Enumeration": ORANGE,
    "Credential Stuffing": "#ff7a45",
    "API Scraping": PURPLE,
    "Bot Activity": "#4d9bff",
    "DDoS Activity": "#ff2d55",
    "Mixed Attack": "#ff0040",
    "Unknown Threat": "#c0c0c0",
}


def coarse_class(attack_type: str) -> str:
    if attack_type == "Normal Traffic":
        return "Normal"
    if attack_type in ("Bot Activity", "API Scraping", "Unknown Threat"):
        return "Suspicious"
    return "Malicious"


COARSE_COLORS = {"Normal": GREEN, "Suspicious": ORANGE, "Malicious": RED}


def install_template() -> None:
    tpl = go.layout.Template()
    tpl.layout = go.Layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color=TEXT, family="Inter, Segoe UI, sans-serif"),
        xaxis=dict(gridcolor=BORDER, zerolinecolor=BORDER, linecolor=BORDER),
        yaxis=dict(gridcolor=BORDER, zerolinecolor=BORDER, linecolor=BORDER),
        colorway=[ACCENT, GREEN, ORANGE, RED, PURPLE, TEAL],
        margin=dict(l=40, r=20, t=40, b=40),
    )
    pio.templates["xaegis"] = tpl
    pio.templates.default = "xaegis"


CSS = f"""
<style>
    .stApp {{ background: {BG}; }}
    section[data-testid="stSidebar"] {{ background: {PANEL}; border-right: 1px solid {BORDER}; }}
    h1, h2, h3, h4 {{ color: {TEXT}; font-family: 'Inter','Segoe UI',sans-serif; }}
    .xaegis-title {{
        font-size: 30px; font-weight: 800; letter-spacing: 3px;
        color: {ACCENT}; text-shadow: 0 0 14px rgba(0,229,255,0.45);
    }}
    .xaegis-sub {{ color: {MUTED}; font-size: 13px; letter-spacing: 1px; margin-top:-6px;}}
    .kpi {{
        background: linear-gradient(160deg, {PANEL_2}, {PANEL});
        border: 1px solid {BORDER}; border-radius: 12px; padding: 14px 16px;
        box-shadow: 0 4px 18px rgba(0,0,0,0.35);
    }}
    .kpi .label {{ color: {MUTED}; font-size: 11px; text-transform: uppercase; letter-spacing: 1px; }}
    .kpi .value {{ color: {TEXT}; font-size: 26px; font-weight: 800; margin-top: 4px; }}
    .kpi .accent {{ color: {ACCENT}; }}
    .pill {{
        display:inline-block; padding: 2px 10px; border-radius: 999px;
        font-size: 11px; font-weight: 700;
    }}
    .feed {{
        background: {PANEL}; border:1px solid {BORDER}; border-radius:10px;
        padding:8px 12px; margin-bottom:6px; font-family: 'JetBrains Mono', monospace;
        font-size:12px;
    }}
    .stButton>button {{
        width:100%; background:{PANEL_2}; color:{TEXT};
        border:1px solid {BORDER}; border-radius:8px; font-weight:600;
        transition: all .15s ease;
    }}
    .stButton>button:hover {{ border-color:{ACCENT}; color:{ACCENT}; box-shadow:0 0 10px rgba(0,229,255,0.25); }}
    div[data-testid="stMetricValue"] {{ color: {TEXT}; }}
</style>
"""
