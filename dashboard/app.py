"""NIKO recovery decision dashboard."""
import json, subprocess, sys
from pathlib import Path
import networkx as nx
import plotly.graph_objects as go
import streamlit as st
ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"
REPORTS = ROOT / "reports"
COLORS = {"GO":"#16834a", "NO-GO":"#bd3038", "RESTRICTED":"#c87816", "UNCERTAIN":"#687386"}
def load_report(path=None):
    path = Path(path) if path else REPORTS / "latest.json"
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(report, dict) or not isinstance(report.get("strategies"), list): raise ValueError("report must include strategies list")
        for s in report["strategies"]:
            if not all(k in s for k in ("id","name","checks","decision","metrics","duration_seconds")): raise ValueError("strategy fields missing")
        source = str(path.relative_to(ROOT) if path.is_relative_to(ROOT) else path).replace("\\", "/")
        return report, source, None
    except Exception as exc:
        fallback = json.loads((FIXTURES / "default.json").read_text(encoding="utf-8"))
        return fallback, "fixtures/default.json", str(exc)
def scenario_names():
    try:
        run = subprocess.run([sys.executable,"-m","niko.cli","list-scenarios"], cwd=ROOT, capture_output=True, text=True, timeout=8)
        if run.returncode == 0:
            names = json.loads(run.stdout)
            if isinstance(names, list) and names: return [str(n) for n in names]
    except Exception: pass
    return ["default", "c_manifest_missing"]
def save_approval(report, decision, note=""):
    REPORTS.mkdir(exist_ok=True)
    value = {"scenario":report.get("scenario"),"strategy":report.get("recommended"),"decision":decision.lower(),"note":note}
    (REPORTS/"approvals.json").write_text(json.dumps(value,indent=2),encoding="utf-8")
    return value

def duration_timing_label(report):
    return "simulated delay for demo" if report.get("timing_mode") == "simulated_delay" else None

def build_duration_chart(report, strategies):
    chart = go.Figure()
    chart.add_bar(x=[s.get("id") for s in strategies], y=[s.get("duration_seconds",0) for s in strategies], marker_color=[COLORS.get(s.get("decision"),COLORS["UNCERTAIN"]) for s in strategies], text=[s.get("decision") for s in strategies], textposition="outside", cliponaxis=False)
    rto_seconds = report.get("rto_seconds", 0)
    chart.add_hline(y=rto_seconds, line_dash="dash", line_color="#333", annotation_text=f"RTO {rto_seconds}s")
    duration_max = max((s.get("duration_seconds", 0) for s in strategies), default=0)
    chart.update_layout(
        title="Recovery duration by strategy",
        xaxis_title="Strategy",
        yaxis_title="Seconds",
        height=400,
        margin=dict(t=65,b=25),
    )
    chart.update_yaxes(range=[0, max(1, duration_max, rto_seconds) * 1.12])
    return chart

st.set_page_config(page_title="NIKO | Recovery readiness", page_icon="🛡️", layout="wide")
st.title("NIKO Recovery Readiness")
st.caption("Check security, transaction integrity, and access policy before restoring service.")
report, source, load_error = load_report()
st.caption(f"Report source: `{source}`" + (f" · latest report unavailable ({load_error})" if load_error else ""))
with st.sidebar:
    st.header("Scenario")
    selected = st.selectbox("Choose a scenario", scenario_names())
    slow_demo = st.checkbox("Slow demo mode")
    if st.button("Run scenario", type="primary", use_container_width=True):
        try:
            command = [sys.executable,"-m","niko.cli","run","--scenario",selected,"--out","reports/latest.json"]
            if slow_demo:
                command.append("--slow")
            result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=120)
            if result.returncode: st.error("Backend run failed: " + (result.stderr.strip() or result.stdout.strip() or f"exit {result.returncode}"))
            else: st.success("Scenario completed"); st.rerun()
        except Exception as exc: st.error(f"Could not run backend CLI: {exc}")
st.warning("GO means the configured checks passed. A human makes the final decision.")
from explainer import explain
strategies = report.get("strategies", [])
cols = st.columns(3)
for col, strategy in zip(cols, strategies):
    with col:
        decision = strategy.get("decision", "UNCERTAIN")
        col.subheader(f"{strategy.get('id','?')} · {strategy.get('name','Strategy')}")
        col.markdown(f"<span style='background:{COLORS.get(decision,COLORS['UNCERTAIN'])};color:white;padding:5px 12px;border-radius:14px;font-weight:700'>{decision}</span>", unsafe_allow_html=True)
        col.write("")
        col.dataframe([{"Check":c.get("id","?"),"Critical":c.get("critical",False),"Status":c.get("status","error").upper(),"Detail":c.get("detail","No detail")} for c in strategy.get("checks",[])], use_container_width=True, hide_index=True)
        explanation, origin = explain(strategy)
        col.caption(f"Explanation · {origin}")
        col.write(explanation)
chart = build_duration_chart(report, strategies)
timing_label = duration_timing_label(report)
if timing_label:
    st.caption(timing_label)
st.plotly_chart(chart, use_container_width=True)
metric_cols = st.columns(3)
for col, strategy in zip(metric_cols, strategies):
    m = strategy.get("metrics",{})
    col.metric(f"{strategy.get('id')} · Orders lost",m.get("orders_lost","—"))
    col.metric(f"{strategy.get('id')} · Data loss",f"{m.get('data_loss_seconds','—')}s")
st.subheader("Recovery dependency path")
graph = nx.DiGraph([("Shop service","Database"),("Database","Dependencies"),("Dependencies","Access policies")])
fig = go.Figure()
for i, (a,b) in enumerate(graph.edges): fig.add_trace(go.Scatter(x=[i,i+1],y=[0,0],mode="lines",line=dict(color="#8290a4",width=3),hoverinfo="skip",showlegend=False))
fig.add_trace(go.Scatter(x=[0,1,2,3],y=[0,0,0,0],mode="markers+text",text=["Shop service","Database","Dependencies","Access policies"],textposition="bottom center",marker=dict(size=23,color="#dce9f8",line=dict(color="#326ca8",width=2)),showlegend=False))
fig.update_layout(height=125,margin=dict(t=4,b=30,l=10,r=10),xaxis=dict(visible=False),yaxis=dict(visible=False),plot_bgcolor="white")
st.plotly_chart(fig,use_container_width=True)
st.subheader("Human approval")
recommended = report.get("recommended")
if not recommended: st.info("No GO strategy is recommended by this report.")
else:
    target = next((s for s in strategies if s.get("id")==recommended),{})
    st.write(f"Recommended strategy: **{recommended} · {target.get('name','')}**")
    choice = st.radio("Your decision",["Approve","Reject"],horizontal=True,key="approval_choice")
    note = st.text_input("Optional note")
    if st.button("Save human decision"):
        save_approval(report, choice, note)
        st.success("Human decision saved to reports/approvals.json")
