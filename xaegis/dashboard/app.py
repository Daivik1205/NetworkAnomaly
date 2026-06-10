"""XAEGIS SOC Dashboard (Streamlit).

The primary product surface: live threat analytics, attack control center,
3D anomaly clustering, SHAP explainability, forensic logs and an embedded user
interaction panel — all reading from / driving the live security gateway.

Run with:  streamlit run xaegis/dashboard/app.py
"""
from __future__ import annotations

import threading
import time

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import requests
import streamlit as st

import config
from xaegis.dashboard import theme
from xaegis.simulation import attacks
from xaegis.storage import db

try:
    from streamlit_autorefresh import st_autorefresh
    _HAVE_AUTOREFRESH = True
except Exception:
    _HAVE_AUTOREFRESH = False

st.set_page_config(page_title="XAEGIS SOC", page_icon="🛡️", layout="wide", initial_sidebar_state="expanded")
theme.install_template()
st.markdown(theme.CSS, unsafe_allow_html=True)

db.init_db()  # ensure schema exists even if dashboard starts first


# --------------------------------------------------------------------------- #
# Data access
# --------------------------------------------------------------------------- #
@st.cache_data(ttl=1.0, show_spinner=False)
def load_events(limit: int = 600) -> pd.DataFrame:
    rows = db.fetch_events(limit=limit)
    if not rows:
        return pd.DataFrame()
    df = pd.DataFrame(rows)
    df["features"] = df["features"].apply(lambda v: db.parse_json_field(v, {}))
    df["model_scores"] = df["model_scores"].apply(lambda v: db.parse_json_field(v, {}))
    df["time"] = pd.to_datetime(df["ts"], unit="s")
    df["coarse"] = df["attack_type"].apply(theme.coarse_class)
    return df


def api_online() -> bool:
    try:
        requests.get(f"{config.API_BASE_URL}/gateway/status", timeout=1.5)
        return True
    except requests.RequestException:
        return False


def run_attack_async(name: str) -> None:
    fn = attacks.ATTACKS[name]

    def _runner():
        try:
            fn()
        except Exception as exc:  # surface failures without killing the thread
            st.session_state["attack_error"] = f"{name}: {exc}"

    threading.Thread(target=_runner, daemon=True).start()
    st.session_state["last_attack"] = f"{name} launched at {time.strftime('%H:%M:%S')}"


# --------------------------------------------------------------------------- #
# Header
# --------------------------------------------------------------------------- #
online = api_online()
hcol1, hcol2 = st.columns([4, 1])
with hcol1:
    st.markdown('<div class="xaegis-title">🛡️ XAEGIS</div>', unsafe_allow_html=True)
    st.markdown('<div class="xaegis-sub">AI-POWERED ADAPTIVE API SECURITY GATEWAY · SOC CONSOLE</div>', unsafe_allow_html=True)
with hcol2:
    status = f'<span class="pill" style="background:{theme.GREEN}22;color:{theme.GREEN}">● GATEWAY ONLINE</span>' if online \
        else f'<span class="pill" style="background:{theme.RED}22;color:{theme.RED}">● GATEWAY OFFLINE</span>'
    st.markdown(status, unsafe_allow_html=True)

if not online:
    st.error("Cannot reach the API gateway at "
             f"{config.API_BASE_URL}. Start it with `python run.py` or "
             "`uvicorn xaegis.gateway.app:app`. The dashboard will populate once it is up.")


# --------------------------------------------------------------------------- #
# Sidebar — Attack Control Center
# --------------------------------------------------------------------------- #
with st.sidebar:
    st.markdown("### ⚔️ Attack Control Center")
    st.caption("Each button fires **real** HTTP traffic through the gateway.")

    if st.button("🟢 Simulate Normal User"):
        run_attack_async("Simulate Normal User")
    st.markdown("---")
    if st.button("💉 Launch SQL Injection"):
        run_attack_async("Launch SQL Injection")
    if st.button("🧬 Launch XSS Attack"):
        run_attack_async("Launch XSS Attack")
    if st.button("📂 Launch Directory Enumeration"):
        run_attack_async("Launch Directory Enumeration")
    if st.button("🔑 Launch Credential Stuffing"):
        run_attack_async("Launch Credential Stuffing")
    if st.button("🕷️ Launch API Scraper"):
        run_attack_async("Launch API Scraper")
    if st.button("🤖 Launch Bot Swarm"):
        run_attack_async("Launch Bot Swarm")
    if st.button("🌊 Launch DDoS Burst"):
        run_attack_async("Launch DDoS Burst")
    if st.button("💥 Launch Mixed Attack Campaign"):
        run_attack_async("Launch Mixed Attack Campaign")

    st.markdown("---")
    if st.session_state.get("last_attack"):
        st.success(st.session_state["last_attack"])
    if st.session_state.get("attack_error"):
        st.error(st.session_state["attack_error"])

    st.markdown("### ⚙️ Console")
    live = st.toggle("Live mode (auto-refresh)", value=True)
    interval = st.slider("Refresh (seconds)", 1, 10, 2)
    if st.button("🗑️ Clear forensic log"):
        db.clear_events()
        load_events.clear()
        st.session_state["last_attack"] = "Forensic log cleared."

if live and _HAVE_AUTOREFRESH:
    st_autorefresh(interval=interval * 1000, key="xaegis_refresh")

load_events.clear()  # always read freshest data on rerun
df = load_events()
stats = db.summary_stats()


# --------------------------------------------------------------------------- #
# KPI cards
# --------------------------------------------------------------------------- #
def kpi(col, label, value, accent=False):
    cls = "value accent" if accent else "value"
    col.markdown(
        f'<div class="kpi"><div class="label">{label}</div>'
        f'<div class="{cls}">{value}</div></div>',
        unsafe_allow_html=True,
    )


k = st.columns(7)
kpi(k[0], "Total Requests", f'{stats["total"]:,}', accent=True)
kpi(k[1], "Allowed", f'{stats["allowed"]:,}')
kpi(k[2], "Blocked", f'{stats["blocked"]:,}')
kpi(k[3], "Throttled", f'{stats["throttled"]:,}')
kpi(k[4], "Active Sessions", f'{stats["active_sessions"]:,}')
kpi(k[5], "Avg Threat", f'{stats["avg_threat"]:.0f}')
kpi(k[6], "Detected Threats", f'{stats["threats"]:,}', accent=True)

st.markdown("")

tabs = st.tabs([
    "📊 Analytics", "🧊 3D Threat Space", "🧠 Explainability (SHAP)",
    "🗂️ Forensic Logs", "🧪 User Interaction",
])

# --------------------------------------------------------------------------- #
# TAB 1 — Analytics
# --------------------------------------------------------------------------- #
with tabs[0]:
    if df.empty:
        st.info("No traffic yet. Use the Attack Control Center or the User Interaction panel to generate events.")
    else:
        c1, c2 = st.columns([2, 1])
        with c1:
            st.subheader("Threat Score Timeline")
            tl = df.sort_values("time")
            fig = px.scatter(
                tl, x="time", y="threat_score", color="coarse",
                color_discrete_map=theme.COARSE_COLORS,
                hover_data=["attack_type", "endpoint", "mitigation_action"],
            )
            fig.add_trace(go.Scatter(
                x=tl["time"], y=tl["threat_score"].rolling(10, min_periods=1).mean(),
                mode="lines", name="Trend", line=dict(color=theme.ACCENT, width=2),
            ))
            fig.update_layout(height=320, yaxis=dict(range=[0, 100]), legend_title_text="")
            st.plotly_chart(fig, use_container_width=True)
        with c2:
            st.subheader("Threat Distribution")
            dist = df["attack_type"].value_counts().reset_index()
            dist.columns = ["attack_type", "count"]
            figd = px.pie(
                dist, names="attack_type", values="count", hole=0.55,
                color="attack_type", color_discrete_map=theme.ATTACK_COLORS,
            )
            figd.update_layout(height=320, showlegend=True, legend=dict(font=dict(size=10)))
            st.plotly_chart(figd, use_container_width=True)

        c3, c4, c5 = st.columns(3)
        with c3:
            st.subheader("Attack Frequency")
            freq = df[df["attack_type"] != "Normal Traffic"]["attack_type"].value_counts().reset_index()
            freq.columns = ["attack_type", "count"]
            if freq.empty:
                st.caption("No attacks detected yet.")
            else:
                figf = px.bar(freq, x="count", y="attack_type", orientation="h",
                              color="attack_type", color_discrete_map=theme.ATTACK_COLORS)
                figf.update_layout(height=280, showlegend=False, yaxis_title="", xaxis_title="")
                st.plotly_chart(figf, use_container_width=True)
        with c4:
            st.subheader("Request Volume")
            vol = df.set_index("time").resample("5s").size().reset_index(name="requests")
            figv = px.area(vol, x="time", y="requests")
            figv.update_traces(line_color=theme.ACCENT, fillcolor="rgba(0,229,255,0.15)")
            figv.update_layout(height=280, xaxis_title="", yaxis_title="")
            st.plotly_chart(figv, use_container_width=True)
        with c5:
            st.subheader("Mitigation Statistics")
            mit = df["mitigation_action"].value_counts().reset_index()
            mit.columns = ["action", "count"]
            figm = px.bar(mit, x="action", y="count", color="action",
                          color_discrete_map=theme.ACTION_COLORS)
            figm.update_layout(height=280, showlegend=False, xaxis_title="", yaxis_title="")
            st.plotly_chart(figm, use_container_width=True)

        st.subheader("Live Event Feed")
        for _, row in df.head(12).iterrows():
            color = theme.ACTION_COLORS.get(row["mitigation_action"], theme.MUTED)
            st.markdown(
                f'<div class="feed">'
                f'<span style="color:{theme.MUTED}">{row["time"].strftime("%H:%M:%S")}</span> · '
                f'<span style="color:{theme.ACCENT}">{row["client_id"]}</span> → '
                f'<b>{row["method"]} {row["raw_path"]}</b> · '
                f'<span style="color:{theme.RISK_COLORS.get(row["risk_level"], theme.TEXT)}">{row["attack_type"]} '
                f'({row["threat_score"]:.0f})</span> · '
                f'<span class="pill" style="background:{color}22;color:{color}">{row["mitigation_action"]} '
                f'{row["response_code"]}</span></div>',
                unsafe_allow_html=True,
            )

# --------------------------------------------------------------------------- #
# TAB 2 — 3D Threat Space
# --------------------------------------------------------------------------- #
with tabs[1]:
    st.subheader("3D Anomaly Clustering")
    st.caption("Axes: Inter-arrival Time · Payload Entropy · Traversal Velocity. "
               "Green = Normal · Orange = Suspicious · Red = Malicious.")
    if df.empty:
        st.info("Generate traffic to populate the threat space.")
    else:
        feat = pd.json_normalize(df["features"])
        plot_df = pd.concat([df[["attack_type", "coarse", "threat_score", "client_id"]].reset_index(drop=True),
                             feat.reset_index(drop=True)], axis=1)
        fig3d = px.scatter_3d(
            plot_df,
            x="inter_arrival_time", y="payload_entropy", z="traversal_velocity",
            color="coarse", color_discrete_map=theme.COARSE_COLORS,
            size="threat_score", size_max=22, opacity=0.8,
            hover_data=["attack_type", "client_id", "threat_score"],
        )
        fig3d.update_layout(
            height=620,
            scene=dict(
                xaxis_title="Inter-arrival Time",
                yaxis_title="Payload Entropy",
                zaxis_title="Traversal Velocity",
                xaxis=dict(backgroundcolor=theme.PANEL, gridcolor=theme.BORDER),
                yaxis=dict(backgroundcolor=theme.PANEL, gridcolor=theme.BORDER),
                zaxis=dict(backgroundcolor=theme.PANEL, gridcolor=theme.BORDER),
            ),
            legend_title_text="",
        )
        st.plotly_chart(fig3d, use_container_width=True)

# --------------------------------------------------------------------------- #
# TAB 3 — Explainability (SHAP)
# --------------------------------------------------------------------------- #
with tabs[2]:
    st.subheader("Explainable AI — Why was this flagged?")
    explained = df[df["explanation"].notna()] if not df.empty else pd.DataFrame()
    if explained.empty:
        st.info("No explained threats yet. Launch an attack (e.g. SQL Injection) to populate SHAP explanations.")
    else:
        options = {
            f'#{r["id"]} · {r["attack_type"]} · score {r["threat_score"]:.0f} · {r["raw_path"]}': r["id"]
            for _, r in explained.head(40).iterrows()
        }
        choice = st.selectbox("Select a flagged request", list(options.keys()))
        ev = db.fetch_event(options[choice])
        exp = db.parse_json_field(ev["explanation"], {})
        scores = db.parse_json_field(ev["model_scores"], {})

        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Threat Score", f'{ev["threat_score"]:.0f}')
        m2.metric("Attack Type", ev["attack_type"])
        m3.metric("Risk Level", ev["risk_level"])
        m4.metric("Confidence", f'{ev["confidence"]*100:.0f}%')

        st.markdown(f"**Explanation method:** `{exp.get('method', 'shap').upper()}`  ·  "
                    f"**Mitigation:** `{ev['mitigation_action']}`")
        st.info(exp.get("narrative", "No narrative available."))

        if exp.get("signatures"):
            st.markdown("**Triggered signatures:** " +
                        " ".join(f'<span class="pill" style="background:{theme.RED}22;color:{theme.RED}">{s}</span>'
                                 for s in exp["signatures"][:12]), unsafe_allow_html=True)

        cc1, cc2 = st.columns(2)
        contributions = exp.get("contributions", {})
        percentages = exp.get("percentages", {})
        ranking = exp.get("ranking", list(contributions.keys()))

        with cc1:
            st.markdown("##### Feature Contribution (SHAP)")
            top = ranking[:8][::-1]
            labels = [config.FEATURE_LABELS.get(f, f) for f in top]
            vals = [contributions.get(f, 0.0) for f in top]
            colors = [theme.RED if v > 0 else theme.GREEN for v in vals]
            figc = go.Figure(go.Bar(x=vals, y=labels, orientation="h", marker_color=colors))
            figc.update_layout(height=360, xaxis_title="SHAP contribution", margin=dict(l=10))
            st.plotly_chart(figc, use_container_width=True)

        with cc2:
            st.markdown("##### Contribution Waterfall")
            top = ranking[:8]
            labels = [config.FEATURE_LABELS.get(f, f) for f in top]
            vals = [contributions.get(f, 0.0) for f in top]
            figw = go.Figure(go.Waterfall(
                orientation="v", x=labels, y=vals,
                connector=dict(line=dict(color=theme.BORDER)),
                increasing=dict(marker=dict(color=theme.RED)),
                decreasing=dict(marker=dict(color=theme.GREEN)),
                base=exp.get("base_value", 0.0),
            ))
            figw.update_layout(height=360, xaxis_tickangle=-30)
            st.plotly_chart(figw, use_container_width=True)

        st.markdown("##### Feature Importance Ranking")
        rank_df = pd.DataFrame({
            "Feature": [config.FEATURE_LABELS.get(f, f) for f in ranking[:13]],
            "Contribution %": [percentages.get(f, 0.0) for f in ranking[:13]],
        })
        st.dataframe(rank_df, use_container_width=True, hide_index=True)

        st.markdown("##### ML Ensemble Breakdown")
        eb1, eb2 = st.columns([2, 1])
        with eb1:
            sdf = pd.DataFrame({
                "Model": ["Isolation Forest", "Local Outlier Factor", "One-Class SVM", "Ensemble"],
                "Anomaly Score": [
                    scores.get("isolation_forest", 0), scores.get("lof", 0),
                    scores.get("one_class_svm", 0), ev["anomaly_score"],
                ],
            })
            figs = px.bar(sdf, x="Model", y="Anomaly Score", color="Model",
                          color_discrete_sequence=[theme.PURPLE, theme.TEAL, theme.ORANGE, theme.ACCENT])
            figs.update_layout(height=300, showlegend=False, yaxis=dict(range=[0, 100]), xaxis_title="")
            st.plotly_chart(figs, use_container_width=True)
        with eb2:
            st.markdown("**Payload snippet**")
            st.code((ev.get("payload_snippet") or "(empty body)")[:200] or "(empty body)")

# --------------------------------------------------------------------------- #
# TAB 4 — Forensic Logs
# --------------------------------------------------------------------------- #
with tabs[3]:
    st.subheader("Forensic Event Log")
    if df.empty:
        st.info("No events recorded yet.")
    else:
        fc1, fc2, fc3 = st.columns([2, 1, 1])
        search = fc1.text_input("Search (client / endpoint / payload)", "")
        atk_filter = fc2.selectbox("Attack type", ["All"] + sorted(df["attack_type"].unique().tolist()))
        act_filter = fc3.selectbox("Mitigation", ["All"] + sorted(df["mitigation_action"].unique().tolist()))

        view = df.copy()
        if search:
            s = search.lower()
            view = view[
                view["client_id"].str.lower().str.contains(s)
                | view["raw_path"].str.lower().str.contains(s)
                | view["payload_snippet"].fillna("").str.lower().str.contains(s)
            ]
        if atk_filter != "All":
            view = view[view["attack_type"] == atk_filter]
        if act_filter != "All":
            view = view[view["mitigation_action"] == act_filter]

        view = view.assign(
            iso=view["model_scores"].apply(lambda d: d.get("isolation_forest", 0)),
            lof=view["model_scores"].apply(lambda d: d.get("lof", 0)),
            svm=view["model_scores"].apply(lambda d: d.get("one_class_svm", 0)),
        )
        table = view[[
            "time", "client_id", "raw_path", "attack_type", "threat_score",
            "iso", "lof", "svm", "mitigation_action", "response_code", "risk_level",
        ]].rename(columns={
            "time": "Timestamp", "client_id": "Client", "raw_path": "Endpoint",
            "attack_type": "Attack Type", "threat_score": "Threat",
            "iso": "ISO", "lof": "LOF", "svm": "SVM",
            "mitigation_action": "Action", "response_code": "Code", "risk_level": "Risk",
        })

        def _style(row):
            color = theme.ACTION_COLORS.get(row["Action"], "")
            return [f"color: {color}; font-weight:600" if c == "Action" else "" for c in row.index]

        def _threat_bg(val):
            # Self-contained green->orange->red gradient (no matplotlib needed).
            try:
                v = max(0.0, min(100.0, float(val))) / 100.0
            except (TypeError, ValueError):
                return ""
            if v < 0.5:
                r, g = int(2 * v * 255), 200
            else:
                r, g = 255, int((1 - 2 * (v - 0.5)) * 200)
            return f"background-color: rgba({r},{g},60,0.35); color:{theme.TEXT}; font-weight:700"

        styled = (table.style
                  .apply(_style, axis=1)
                  .map(_threat_bg, subset=["Threat"])
                  .format({"Timestamp": lambda t: t.strftime("%H:%M:%S"), "Threat": "{:.0f}",
                           "ISO": "{:.0f}", "LOF": "{:.0f}", "SVM": "{:.0f}"}))
        st.dataframe(styled, use_container_width=True, height=520, hide_index=True)
        st.caption(f"Showing {len(table)} of {len(df)} recent events.")

# --------------------------------------------------------------------------- #
# TAB 5 — User Interaction
# --------------------------------------------------------------------------- #
with tabs[4]:
    st.subheader("Embedded User Interaction Panel")
    st.caption("Drive legitimate traffic through the gateway — compare it against attacks. "
               "All requests use client id `demo-console`.")

    def _demo(method, path, **kw):
        h = {"X-Client-Id": "demo-console", "User-Agent": attacks.HUMAN_UAS[0]}
        h.update(kw.pop("headers", {}))
        try:
            r = requests.request(method, f"{config.API_BASE_URL}{path}", headers=h, timeout=4, **kw)
            return r.status_code, r.json() if r.headers.get("content-type", "").startswith("application/json") else r.text
        except requests.RequestException as e:
            return 0, str(e)

    ic1, ic2 = st.columns(2)
    with ic1:
        st.markdown("##### 🔐 Login")
        u = st.text_input("Username", "analyst")
        p = st.text_input("Password", "soc2024", type="password")
        if st.button("Login"):
            code, body = _demo("POST", "/auth/login", json={"username": u, "password": p})
            if code == 200:
                st.session_state["demo_token"] = body.get("token", "")
                st.success(f"Logged in ({code}). Token stored.")
            else:
                st.error(f"Login failed ({code}): {body}")

        st.markdown("##### 🔎 Search Products")
        q = st.text_input("Query", "firewall")
        if st.button("Search"):
            code, body = _demo("POST", "/search", json={"query": q})
            st.write(f"Status {code}")
            st.json(body)

    with ic2:
        st.markdown("##### 🛍️ Browse Products")
        if st.button("Get all products"):
            code, body = _demo("GET", "/products")
            st.write(f"Status {code}")
            st.json(body)
        pid = st.number_input("Product ID", min_value=1, max_value=10, value=1)
        if st.button("Get product"):
            code, body = _demo("GET", f"/products/{int(pid)}")
            st.write(f"Status {code}")
            st.json(body)

        st.markdown("##### 💬 Submit Feedback")
        msg = st.text_area("Message", "Excellent service!")
        rating = st.slider("Rating", 1, 5, 5)
        if st.button("Send feedback"):
            code, body = _demo("POST", "/feedback", json={"name": "Demo User", "message": msg, "rating": rating})
            st.write(f"Status {code}")
            st.json(body)

st.markdown(
    f'<div style="text-align:center;color:{theme.MUTED};font-size:11px;margin-top:18px">'
    "XAEGIS · AI-Powered Adaptive API Security Gateway · Final Year Engineering Project</div>",
    unsafe_allow_html=True,
)
