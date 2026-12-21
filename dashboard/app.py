"""NIKO recovery decision dashboard."""
import hashlib
import json
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
import networkx as nx
import plotly.graph_objects as go
import streamlit as st
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from niko.report_export import export_report_markdown
from niko.config import DEFAULT_RPO_SECONDS, DEFAULT_RTO_SECONDS
from niko.incident_spec import (
    FAULT_DESCRIPTIONS,
    SCENARIO_EXAMPLES,
    validate_incident_spec,
)
from niko.runbook import generate_runbook
from niko.shop.seed import DEFAULT_MISSING_ORDERS_IN_OLD_SNAPSHOT
from explainer import explain, suggest_faults_from_description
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
    return [
        "default",
        "c_incompatible_patch",
        "c_vulnerable_restore",
        "c_missing_transactions",
        "c_policy_disabled",
        "c_manifest_missing",
    ]
def save_approval(report, decision, note="", report_path=None):
    normalized_decision = decision.strip().lower()
    if normalized_decision not in {"approve", "reject"}:
        raise ValueError("Decision must be Approve or Reject")
    justification = note.strip()
    if normalized_decision == "approve" and not justification:
        raise ValueError("A justification note is required to approve a strategy")

    report_file = Path(report_path) if report_path else REPORTS / "latest.json"
    report_digest = hashlib.sha256(report_file.read_bytes()).hexdigest()
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    value = {
        "scenario": report.get("scenario"),
        "strategy": report.get("recommended"),
        "decision": normalized_decision,
        "note": justification,
        "justification": justification,
        "report_sha256": report_digest,
    }
    value["approved_at" if normalized_decision == "approve" else "rejected_at"] = timestamp
    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / "approvals.json").write_text(
        json.dumps(value, indent=2) + "\n",
        encoding="utf-8",
    )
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

def render_restore_points(restore_points):
    items = restore_points.get("items")
    if not isinstance(items, list):
        return
    valid_items = [item for item in items if isinstance(item, dict) and item.get("id")]
    if not valid_items:
        return
    st.subheader("Restore points")
    st.caption(
        f"Retention window: {restore_points.get('retention_minutes', '—')} minutes · "
        f"Selected: {restore_points.get('selected_id') or 'none'}"
    )
    st.dataframe(
        [
            {
                "Restore point": item.get("id"),
                "Age (minutes)": item.get("age_minutes"),
                "Clean": item.get("clean"),
                "Selected": item.get("selected"),
                "Reason": item.get("reason"),
            }
            for item in items
        ],
        width="stretch",
        hide_index=True,
    )
    point_ids = [item["id"] for item in valid_items]
    selected_id = restore_points.get("selected_id")
    recommended_index = point_ids.index(selected_id) if selected_id in point_ids else 0
    inspected_id = st.selectbox(
        "Inspect restore point",
        point_ids,
        index=recommended_index,
        key="restore_point_selector",
    )
    inspected = next(item for item in valid_items if item["id"] == inspected_id)
    st.caption(inspected.get("reason", ""))
    st.dataframe(
        inspected.get("checks", []),
        width="stretch",
        hide_index=True,
    )
    if restore_points.get("warning"):
        st.warning(restore_points["warning"])

def render_version_options(version_options):
    options = version_options.get("options")
    if not isinstance(options, list):
        return
    st.subheader("Version options")
    st.caption(
        f"{version_options.get('package', 'Package')}: "
        f"{version_options.get('current', 'unknown')} → "
        f"{version_options.get('recommended') or 'no recommendation'}"
    )
    st.dataframe(
        [
            {
                "Option": option.get("kind"),
                "Version": option.get("version"),
                "Service health": option.get("service_health"),
                "Patch present": option.get("patch_present"),
                "Detail": option.get("detail"),
            }
            for option in options
        ],
        width="stretch",
        hide_index=True,
    )
    st.caption(version_options.get("reason", ""))

def render_sbom(sbom):
    components = sbom.get("components")
    summary = sbom.get("summary")
    if not isinstance(components, list) or not isinstance(summary, dict):
        return
    st.subheader("Software bill of materials")
    total_cols = st.columns(2)
    total_cols[0].metric("Components", summary.get("total", len(components)))
    total_cols[1].metric("Vulnerable components", summary.get("vulnerable", "—"))
    st.dataframe(
        [
            {
                "Package": component.get("name"),
                "Version": component.get("version"),
                "Ecosystem": component.get("ecosystem"),
                "Vulnerable": component.get("vulnerable"),
                "Advisory": component.get("advisory_id"),
                "Fixed version": component.get("fixed_version"),
                "Package URL": component.get("purl"),
            }
            for component in components
        ],
        width="stretch",
        hide_index=True,
    )

def render_continuity(continuity):
    strategies = continuity.get("strategies")
    if not isinstance(strategies, list):
        return
    rows = [
        {
            "Strategy": strategy.get("strategy"),
            "Business service": service.get("service"),
            "Reopen status": service.get("status"),
            "Failed checks": ", ".join(service.get("failed_checks", [])) or "None",
            "Reason": service.get("reason"),
        }
        for strategy in strategies
        for service in strategy.get("services", [])
    ]
    if not rows:
        return
    st.subheader("Continuity · derived")
    st.caption(
        f"Derived from {continuity.get('source', 'configured check requirements')}; "
        "informational only and does not change decisions."
    )
    st.dataframe(rows, width="stretch", hide_index=True)

def render_impact(impact):
    nodes = impact.get("nodes")
    edges = impact.get("edges")
    failures = impact.get("failures")
    if not isinstance(nodes, list) or not nodes or not isinstance(edges, list) or not isinstance(failures, list):
        return

    st.subheader("Recovery dependency path")
    graph = nx.DiGraph()
    graph.add_nodes_from((node["id"], node) for node in nodes)
    graph.add_edges_from((edge["from"], edge["to"]) for edge in edges)
    node_ids = [node["id"] for node in nodes]
    labels = {node["id"]: node.get("label", node["id"]) for node in nodes}
    selected_failure = st.selectbox(
        "Simulate failure of...",
        node_ids,
        format_func=lambda node_id: labels[node_id],
        key="impact_failure_selector",
    )
    failure = next((item for item in failures if item.get("failed") == selected_failure), None)
    if failure:
        st.info(failure.get("business_impact", "No business impact detail available."))
        affected = failure.get("affected", [])
        st.caption(
            "Affected components: "
            + (", ".join(labels.get(node_id, node_id) for node_id in affected) or "none")
        )

    positions = nx.spring_layout(graph, seed=42)
    edge_x, edge_y = [], []
    for source, target in graph.edges:
        edge_x.extend([positions[source][0], positions[target][0], None])
        edge_y.extend([positions[source][1], positions[target][1], None])
    affected_ids = set(failure.get("affected", [])) if failure else set()
    node_colors = [
        "#bd3038" if node_id == selected_failure
        else "#f0a04b" if node_id in affected_ids
        else "#16834a" if graph.nodes[node_id].get("status") == "pass"
        else "#bd3038" if graph.nodes[node_id].get("status") == "fail"
        else "#c87816"
        for node_id in node_ids
    ]
    figure = go.Figure()
    figure.add_trace(
        go.Scatter(
            x=edge_x,
            y=edge_y,
            mode="lines",
            line=dict(color="#8290a4", width=2),
            hoverinfo="skip",
            showlegend=False,
        )
    )
    figure.add_trace(
        go.Scatter(
            x=[positions[node_id][0] for node_id in node_ids],
            y=[positions[node_id][1] for node_id in node_ids],
            mode="markers+text",
            text=[labels[node_id] for node_id in node_ids],
            textposition="bottom center",
            hovertext=[
                f"{labels[node_id]} · {graph.nodes[node_id].get('type', 'component')} · "
                f"{graph.nodes[node_id].get('status', 'unknown')}"
                for node_id in node_ids
            ],
            hoverinfo="text",
            marker=dict(size=24, color=node_colors, line=dict(color="#326ca8", width=1)),
            showlegend=False,
        )
    )
    figure.update_layout(
        height=360,
        margin=dict(t=10, b=55, l=20, r=20),
        xaxis=dict(visible=False),
        yaxis=dict(visible=False),
        plot_bgcolor="white",
    )
    st.plotly_chart(figure, width="stretch")

st.set_page_config(page_title="NIKO | Recovery readiness", page_icon="🛡️", layout="wide")
st.title("NIKO Recovery Readiness")
st.caption("Enter an incident and review NIKO's recovery decision.")
report_path = st.session_state.get("incident_report_path")
report, source, load_error = load_report(report_path)
with st.sidebar:
    st.header("Describe the incident")
    st.caption("The description is a label only. Decisions use the fixed fault list and recovery checks.")
    example_names = list(SCENARIO_EXAMPLES)
    selected_example = st.selectbox(
        "Quick examples",
        example_names,
        format_func=lambda name: SCENARIO_EXAMPLES[name]["title"],
        key="incident_example",
    )
    previous_example = st.session_state.get("loaded_incident_example")
    if selected_example != previous_example:
        example = SCENARIO_EXAMPLES[selected_example]
        st.session_state["incident_title"] = example["title"]
        st.session_state["incident_description"] = example["description"]
        st.session_state["incident_faults"] = list(example["faults"])
        st.session_state["incident_missing_orders"] = DEFAULT_MISSING_ORDERS_IN_OLD_SNAPSHOT
        st.session_state["incident_rto"] = DEFAULT_RTO_SECONDS
        st.session_state["incident_rpo"] = DEFAULT_RPO_SECONDS
        st.session_state["loaded_incident_example"] = selected_example
    title = st.text_input("Incident title", max_chars=80, key="incident_title")
    description = st.text_area("Incident description", max_chars=500, key="incident_description")
    if st.button("Suggest faults from my description"):
        suggested_faults, suggestion_source = suggest_faults_from_description(description)
        st.session_state["suggested_faults"] = suggested_faults
        st.session_state["suggested_faults_source"] = suggestion_source
        st.session_state["suggested_faults_review"] = suggested_faults
    suggested_faults = st.session_state.get("suggested_faults")
    if isinstance(suggested_faults, list):
        source_label = st.session_state.get("suggested_faults_source", "keywords")
        st.caption(f"Fault suggestion source: {source_label}. Confirm before applying.")
        st.multiselect(
            "Confirm suggested faults",
            options=list(FAULT_DESCRIPTIONS),
            format_func=lambda fault: f"{fault} — {FAULT_DESCRIPTIONS[fault]}",
            key="suggested_faults_review",
        )
        if st.button("Use suggested faults"):
            st.session_state["incident_faults"] = st.session_state[
                "suggested_faults_review"
            ]
    faults = st.multiselect(
        "Faults to simulate",
        options=list(FAULT_DESCRIPTIONS),
        format_func=lambda fault: f"{fault} — {FAULT_DESCRIPTIONS[fault]}",
        key="incident_faults",
    )
    rto_seconds = st.number_input(
        "RTO (seconds)",
        min_value=0.1,
        step=1.0,
        key="incident_rto",
    )
    rpo_seconds = st.number_input(
        "RPO (seconds)",
        min_value=0.1,
        step=1.0,
        key="incident_rpo",
    )
    missing_orders = st.number_input(
        "Missing orders in old snapshot",
        min_value=0,
        max_value=120,
        step=1,
        key="incident_missing_orders",
    )
    treatment_labels = {
        "AI planner": "ai",
        "Rules planner": "rules",
        "Fixed strategies A/B/C": "legacy",
    }
    treatment_label = st.selectbox("Treatment", list(treatment_labels))
    treatment = treatment_labels[treatment_label]
    slow_demo = st.checkbox(
        "Slow legacy demo mode",
        disabled=treatment != "legacy",
    )
    if st.button("Run incident", type="primary", width="stretch"):
        incident_input = {
            "title": title,
            "description": description,
            "faults": faults,
            "missing_orders_in_old_snapshot": missing_orders,
            "rto_seconds": rto_seconds,
            "rpo_seconds": rpo_seconds,
        }
        try:
            validated_incident = validate_incident_spec(incident_input)
        except ValueError as exc:
            st.error(str(exc))
        else:
            run_dir = Path(tempfile.mkdtemp(prefix="niko-dashboard-"))
            incident_path = run_dir / "incident.json"
            output_path = run_dir / "report.json"
            sandbox_path = run_dir / "sandbox"
            incident_path.write_text(
                json.dumps(validated_incident, indent=2) + "\n",
                encoding="utf-8",
            )
            command = [
                sys.executable,
                "-m",
                "niko.cli",
                "run",
                "--incident",
                str(incident_path),
                "--planner",
                treatment,
                "--out",
                str(output_path),
                "--sandbox-dir",
                str(sandbox_path),
            ]
            if slow_demo:
                command.append("--slow")
            try:
                result = subprocess.run(
                    command,
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                if result.returncode:
                    st.error(
                        "Backend run failed: "
                        + (result.stderr.strip() or result.stdout.strip() or f"exit {result.returncode}")
                    )
                else:
                    st.session_state["incident_report_path"] = str(output_path)
                    st.success("Incident evaluated")
                    st.rerun()
            except Exception as exc:
                st.error(f"Could not run backend CLI: {exc}")
st.caption(f"Report source: `{source}`" + (f" · latest report unavailable ({load_error})" if load_error else ""))
st.warning("GO means the configured checks passed. A human makes the final decision.")
strategies = report.get("strategies", [])
incident = report.get("incident")
if isinstance(incident, dict):
    st.subheader("Incident")
    st.text(incident.get("title", ""))
    st.text(incident.get("description", ""))
cols = st.columns(min(3, max(1, len(strategies))))
for col, strategy in zip(cols, strategies):
    with col:
        decision = strategy.get("decision", "UNCERTAIN")
        col.subheader(f"{strategy.get('id','?')} · {strategy.get('name','Strategy')}")
        col.markdown(f"<span style='background:{COLORS.get(decision,COLORS['UNCERTAIN'])};color:white;padding:5px 12px;border-radius:14px;font-weight:700'>{decision}</span>", unsafe_allow_html=True)
        col.write("")
        col.dataframe([{"Check":c.get("id","?"),"Critical":c.get("critical",False),"Status":c.get("status","error").upper(),"Detail":c.get("detail","No detail")} for c in strategy.get("checks",[])], width="stretch", hide_index=True)
        source = strategy.get("source")
        if source:
            rationale_origin = "rules-generated" if source == "rules" else "AI-generated"
            col.caption(f"Source: {source} · {rationale_origin} rationale")
            col.text(strategy.get("rationale", ""))
            col.dataframe(
                [
                    {"Step": index, "Action": step.get("action"), "Parameters": step.get("params", {})}
                    for index, step in enumerate(strategy.get("steps", []), start=1)
                ],
                width="stretch",
                hide_index=True,
            )
            col.dataframe(
                strategy.get("step_log", []),
                width="stretch",
                hide_index=True,
            )
        explanation, origin = explain(strategy)
        col.caption(f"Explanation · {origin}")
        col.write(explanation)
chart = build_duration_chart(report, strategies)
timing_label = duration_timing_label(report)
if timing_label:
    st.caption(timing_label)
st.plotly_chart(chart, width="stretch")
if isinstance(report.get("restore_points"), dict):
    render_restore_points(report["restore_points"])
if isinstance(report.get("version_options"), dict):
    render_version_options(report["version_options"])
if isinstance(report.get("sbom"), dict):
    render_sbom(report["sbom"])
if isinstance(report.get("continuity"), dict):
    render_continuity(report["continuity"])
metric_cols = st.columns(3)
for col, strategy in zip(metric_cols, strategies):
    m = strategy.get("metrics",{})
    col.metric(f"{strategy.get('id')} · Orders lost",m.get("orders_lost","—"))
    col.metric(f"{strategy.get('id')} · Data loss",f"{m.get('data_loss_seconds','—')}s")
if isinstance(report.get("impact"), dict):
    render_impact(report["impact"])
st.subheader("Human approval")
report_download = export_report_markdown(report)
st.download_button(
    "Download decision report",
    data=report_download,
    file_name=f"{report.get('scenario', 'scenario')}-decision-report.md",
    mime="text/markdown",
)
st.download_button(
    "Download recovery runbook",
    data=generate_runbook(report),
    file_name=f"{report.get('scenario', 'scenario')}-recovery-runbook.md",
    mime="text/markdown",
)
recommended = report.get("recommended")
if not recommended: st.info("No GO strategy is recommended by this report.")
else:
    target = next((s for s in strategies if s.get("id")==recommended),{})
    st.write(f"Recommended strategy: **{recommended} · {target.get('name','')}**")
    choice = st.radio("Your decision",["Approve","Reject"],horizontal=True,key="approval_choice")
    note = st.text_area("Justification note")
    if st.button("Save human decision"):
        report_path = Path(source)
        if not report_path.is_absolute():
            report_path = ROOT / report_path
        try:
            save_approval(report, choice, note, report_path=report_path)
        except (OSError, ValueError) as exc:
            st.error(f"Could not save human decision: {exc}")
        else:
            st.success("Human decision saved to reports/approvals.json")
