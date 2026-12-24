"""NIKO recovery decision dashboard."""
import hashlib
import json
import os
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
from guided_assistant import (
    MAX_CHAT_CHARS,
    MAX_INPUT_CHARS,
    MAX_JUSTIFICATION_CHARS,
    GuidedAssistantError,
    answer_chat,
    build_diagnosis_input,
    diagnose_problem,
    export_guided_report_markdown,
    generate_approved_guide,
    prepare_user_text,
    run_supported_tests,
)
from problem_detector import (
    MAX_DETECTION_FILE_BYTES,
    DetectorError,
    detect_uploaded_files,
    input_fingerprint,
)
FIXTURES = ROOT / "fixtures"
REPORTS = ROOT / "reports"
COLORS = {"GO":"#146c43", "NO-GO":"#b4232c", "RESTRICTED":"#9a4d00", "UNCERTAIN":"#4b5563"}
AI_ADVICE_COLOR = "#6d28d9"
SEVERITY_COLORS = {
    "critical": "#991b1b",
    "high": "#9a3412",
    "medium": "#854d0e",
    "moderate": "#854d0e",
    "low": "#1d4ed8",
}
FLOW_STEPS = ("Input", "Detect", "Diagnose", "Compare", "Approve", "Guide", "Report")


DARK_PALETTE = {
    "bg": "#0d1117",
    "surface": "#161b22",
    "border": "#30363d",
    "text": "#e6edf3",
    "muted": "#b1bac4",
    "accent": "#2f81f7",
    "accent_dark": "#1d4ed8",
    "header_bg": "#0d1117",
    "header_border": "#30363d",
    "title_fg": "#f0f6fc",
    "subtitle_fg": "#b1bac4",
    "note_bg": "#152238",
    "note_border": "#2f81f7",
    "note_fg": "#e6edf3",
    "step_done_bg": "#152238",
    "step_done_fg": "#93c5fd",
    "step_done_border": "#2f81f7",
    "step_active_bg": "#1d4ed8",
    "step_active_fg": "#ffffff",
    "step_active_border": "#3b82f6",
    "step_idle_bg": "#161b22",
    "step_idle_fg": "#b1bac4",
    "step_idle_border": "#30363d",
}


def _theme_palette():
    return DARK_PALETTE


def _badge_html(text, bg, fg="#ffffff"):
    from html import escape

    safe = escape(str(text))
    return (
        f"<span style='display:inline-block;background:{bg};color:{fg};"
        "padding:2px 10px;border-radius:999px;font-size:0.78rem;font-weight:700;"
        f"letter-spacing:0.02em;margin-right:6px;vertical-align:middle;'>{safe}</span>"
    )


def _severity_badge_html(severity):
    key = str(severity or "unknown").strip().lower()
    for token, color in SEVERITY_COLORS.items():
        if token in key:
            return _badge_html(severity, color)
    return _badge_html(severity or "unknown", "#4b5563")


def _finding_status_badge_html(status):
    key = str(status or "unknown").strip().lower()
    if key == "confirmed":
        return _badge_html("confirmed", "#0f766e")
    if key == "suspected":
        return _badge_html("suspected", "#854d0e")
    return _badge_html(status or "unknown", "#4b5563")


def _render_step_progress(active_index):
    pal = _theme_palette()
    items = []
    for idx, name in enumerate(FLOW_STEPS):
        if idx < active_index:
            style = (
                f"background:{pal['step_done_bg']};color:{pal['step_done_fg']};"
                f"border:1px solid {pal['step_done_border']};"
            )
        elif idx == active_index:
            style = (
                f"background:{pal['step_active_bg']};color:{pal['step_active_fg']};"
                f"border:1px solid {pal['step_active_border']};font-weight:700;"
            )
        else:
            style = (
                f"background:{pal['step_idle_bg']};color:{pal['step_idle_fg']};"
                f"border:1px solid {pal['step_idle_border']};"
            )
        items.append(
            f"<div style='flex:1;text-align:center;padding:8px 6px;"
            f"border-radius:8px;font-size:0.86rem;white-space:nowrap;{style}'>"
            f"{idx + 1}. {name}</div>"
        )
    st.markdown(
        "<div style='display:flex;gap:8px;flex-wrap:wrap;margin:10px 0 18px 0;'>"
        + "".join(items)
        + "</div>",
        unsafe_allow_html=True,
    )


def _inject_ui_theme():
    pal = _theme_palette()
    st.markdown(
        f"""
        <style>
        html, body, .stApp, [data-testid="stAppViewContainer"], [data-testid="stMain"] {{
            background-color: {pal['bg']} !important;
            color: {pal['text']} !important;
        }}
        [data-testid="stHeader"] {{
            background-color: {pal['bg']} !important;
            border-bottom: none !important;
        }}
        [data-testid="stSidebar"] {{
            background-color: {pal['surface']} !important;
            border-right: 1px solid {pal['border']} !important;
        }}
        .block-container {{
            padding-top: 8.75rem !important;
            padding-bottom: 3rem;
            max-width: 1220px;
        }}
        h1 {{ font-size: 1.85rem !important; letter-spacing: -0.02em; margin: 0 0 0.15rem 0 !important; padding-top: 0 !important; color: {pal['title_fg']} !important; }}
        h2 {{ font-size: 1.35rem !important; margin-top: 1.5rem; margin-bottom: 0.5rem; color: {pal['title_fg']} !important; }}
        h3 {{ color: {pal['title_fg']} !important; }}
        p, li, label {{ font-size: 0.96rem; line-height: 1.5; color: {pal['text']}; }}
        [data-testid="stCaptionContainer"], [data-testid="stCaptionContainer"] p {{
            color: {pal['subtitle_fg']} !important;
            opacity: 1 !important;
        }}
        .niko-note {{
            background: {pal['note_bg']};
            border: 1px solid {pal['note_border']};
            border-radius: 8px;
            padding: 10px 14px;
            margin: 8px 0 12px 0;
            color: {pal['note_fg']};
            font-size: 0.94rem;
        }}
        .st-key-niko_sticky_header {{
            position: fixed;
            top: 2.875rem;
            left: 0;
            right: 0;
            z-index: 999;
            background-color: {pal['header_bg']} !important;
            border-bottom: 1px solid {pal['header_border']};
            padding: 0.5rem 2.25rem 0.6rem 2.25rem;
        }}
        .st-key-niko_sticky_header [data-testid="stHorizontalBlock"] {{
            justify-content: flex-start !important;
            align-items: center !important;
            gap: 16px !important;
        }}
        .st-key-niko_sticky_header [data-testid="column"]:first-child {{
            flex: 0 0 72px !important;
            min-width: 72px !important;
            max-width: 72px !important;
        }}
        .st-key-niko_sticky_header [data-testid="column"]:last-child {{
            flex: 1 1 auto !important;
            min-width: 0 !important;
        }}
        .st-key-niko_sticky_header h1 {{
            color: {pal['title_fg']} !important;
        }}
        .st-key-niko_sticky_header [data-testid="stCaptionContainer"],
        .st-key-niko_sticky_header [data-testid="stCaptionContainer"] p {{
            color: {pal['subtitle_fg']} !important;
            opacity: 1 !important;
            margin-bottom: 0 !important;
        }}
        [data-testid="stFileUploaderDropzone"] {{
            background-color: {pal['surface']} !important;
            border: 1px dashed {pal['border']} !important;
            color: {pal['text']} !important;
        }}
        [data-testid="stVerticalBlockBorderWrapper"] {{
            background-color: {pal['surface']} !important;
            border-color: {pal['border']} !important;
        }}
        </style>
        """,
        unsafe_allow_html=True,
    )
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
def _subprocess_env_with_secrets():
    env = os.environ.copy()
    for name in ("GEMINI_API_KEY", "GEMINI_MODEL"):
        if not env.get(name):
            try:
                value = st.secrets.get(name)
                if isinstance(value, str) and value.strip():
                    env[name] = value.strip()
            except Exception:
                pass
    return env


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
        plot_bgcolor="rgba(128,128,128,0.06)",
        paper_bgcolor="rgba(0,0,0,0)",
    )
    st.plotly_chart(figure, width="stretch")

LOGO_PATH = ROOT / "dashboard" / "assets" / "niko-logo.png"
st.set_page_config(
    page_title="NIKO | Recovery readiness",
    page_icon=str(LOGO_PATH) if LOGO_PATH.is_file() else "🛡️",
    layout="wide",
)
_inject_ui_theme()
with st.container(key="niko_sticky_header"):
    if LOGO_PATH.is_file():
        _logo_col, _title_col = st.columns([1, 7], vertical_alignment="center")
        with _logo_col:
            st.image(str(LOGO_PATH), width=76)
        with _title_col:
            st.title("NIKO Guided Security Assistant")
            st.caption(
                "Defensive guidance only. AI text is never executed, and fixed checks and rules "
                "remain authoritative."
            )
    else:
        st.title("NIKO Guided Security Assistant")
        st.caption(
            "Defensive guidance only. AI text is never executed, and fixed checks and rules "
            "remain authoritative."
        )
st.markdown(
    "<div class='niko-note'><strong>Demo notice:</strong> "
    "Demo, simulated incident in a sandbox. NIKO tests on its own practice shop, "
    "never on your real system.</div>",
    unsafe_allow_html=True,
)
_active_case = st.session_state.get("guided_case")
_active_detection = st.session_state.get("guided_detection")
if _active_case and _active_case.get("approval"):
    _current_step = 6 if _active_case.get("guide") else 5
elif _active_case:
    _current_step = 4
elif _active_detection:
    _current_step = 1
else:
    _current_step = 0
_render_step_progress(_current_step)

st.header("1. INPUT")
with st.container(border=True):
    uploaded_files = st.file_uploader(
        "Import logs, requirements.txt, or package-lock.json files (optional)",
        type=["log", "txt", "json", "jsonl", "out"],
        accept_multiple_files=True,
        key="guided_detection_upload",
    )
    st.caption(
        f"Each file is checked up to {MAX_DETECTION_FILE_BYTES:,} bytes. "
        f"Diagnosis context is limited to {MAX_INPUT_CHARS:,} characters. "
        "Files are read only; they are never executed or installed."
    )
    st.markdown("**Add context (optional)**")
    problem_description = st.text_area(
        "Describe the problem",
        max_chars=MAX_INPUT_CHARS,
        height=140,
        placeholder="Add context (optional) — describe symptoms, errors, or what changed...",
        label_visibility="collapsed",
        key="guided_problem_text",
    )

uploaded_data = []
oversized_uploads = []
for uploaded_file in uploaded_files or []:
    if uploaded_file.size > MAX_DETECTION_FILE_BYTES:
        oversized_uploads.append((uploaded_file.name, uploaded_file.size))
    else:
        uploaded_data.append((uploaded_file.name, uploaded_file.getvalue()))
current_input_fingerprint = input_fingerprint(
    problem_description,
    uploaded_data,
    oversized_uploads,
)
if (
    st.session_state.get("guided_detection_fingerprint")
    and st.session_state["guided_detection_fingerprint"] != current_input_fingerprint
):
    for key in (
        "guided_detection",
        "guided_detection_fingerprint",
        "guided_detection_error",
        "guided_case",
        "guided_error",
    ):
        st.session_state.pop(key, None)

if st.button("Detect problems", type="primary", key="guided_detect"):
    st.session_state.pop("guided_case", None)
    st.session_state.pop("guided_error", None)
    st.session_state.pop("guided_detection_error", None)
    try:
        detection = detect_uploaded_files(
            uploaded_data,
            skipped_files=oversized_uploads,
        )
        detection["nothing_detected"] = not detection["findings"]
        st.session_state["guided_detection"] = detection
        st.session_state["guided_detection_fingerprint"] = current_input_fingerprint
    except DetectorError as exc:
        st.session_state["guided_detection_error"] = str(exc)

if st.session_state.get("guided_detection_error"):
    st.error(st.session_state["guided_detection_error"])

detection = st.session_state.get("guided_detection")
selected_findings = []
if detection:
    st.header("2. PROBLEM DETECTION")
    st.caption(f"Dependency check source: {detection['source_used']}")
    if detection["nothing_detected"]:
        st.info("Nothing detected in what was checked")
    elif detection["findings"]:
        st.write("Select the findings to include in diagnosis and the report:")
        for index, finding in enumerate(detection["findings"]):
            with st.container(border=True):
                st.markdown(
                    _severity_badge_html(finding.get("severity"))
                    + _finding_status_badge_html(finding.get("status"))
                    + f" <strong>{finding['problem']}</strong>",
                    unsafe_allow_html=True,
                )
                st.caption(
                    f"{finding['file']}:{finding['line']} · {finding['severity']} · "
                    f"{finding['status']} · {finding['source']}"
                )
                if finding["source"].startswith(("OSV:", "Demo data:", "Local data:")):
                    st.caption(
                        f"Summary: {finding.get('summary', 'unknown')} · "
                        f"Fixed version: {finding.get('fixed_version', 'unknown')}"
                    )
                st.code(finding["evidence"])
                if st.checkbox(
                    "Include this finding",
                    key=(
                        f"guided_finding_{current_input_fingerprint[:12]}_"
                        f"{index}"
                    ),
                ):
                    selected_findings.append(finding)
    for warning in detection["warnings"]:
        st.warning(warning)
    st.markdown("**Not checked**")
    for item in detection["not_checked"]:
        st.text(f"- {item}")
    if st.button("Analyze selected findings", key="guided_analyze_selected"):
        st.session_state.pop("guided_case", None)
        st.session_state.pop("guided_error", None)
        for key in (
            "guided_option_choice",
            "guided_approval_justification",
            "guided_chat_question",
        ):
            st.session_state.pop(key, None)
        try:
            problem_text = build_diagnosis_input(
                problem_description,
                selected_findings,
            )
            case, error = diagnose_problem(problem_text)
            if error:
                st.session_state["guided_error"] = error
            elif case is not None:
                if selected_findings:
                    case["testing"] = run_supported_tests(
                        case["input"],
                        case["diagnosis"],
                    )
                else:
                    case["testing"] = {
                        "status": "UNCERTAIN",
                        "label": "Not tested",
                        "message": (
                            "Nothing detected in what was checked."
                            if detection["nothing_detected"]
                            else "No findings were selected; no sandbox test was run."
                        ),
                        "options": [],
                        "recommended_option_id": None,
                        "recommendation_reason": (
                            "No selected detector finding supports a fixed-rule decision."
                        ),
                        "ai_suggested_option_id": case["diagnosis"][
                            "recommended_option_id"
                        ],
                        "ai_suggestion_reason": case["diagnosis"][
                            "recommendation_reason"
                        ],
                    }
                selected_ids = {finding["id"] for finding in selected_findings}
                case["detection"] = {
                    **detection,
                    "findings": [
                        {
                            **{
                                key: value
                                for key, value in finding.items()
                                if key != "nearby_log_context"
                            },
                            "selected": finding["id"] in selected_ids,
                        }
                        for finding in detection["findings"]
                    ],
                    "selected_ids": sorted(selected_ids),
                }
                case["approval"] = None
                case["guide"] = None
                case["guide_error"] = None
                case["chat"] = []
                st.session_state["guided_case"] = case
        except GuidedAssistantError as exc:
            st.session_state["guided_error"] = str(exc)
if st.session_state.get("guided_error"):
    st.error(st.session_state["guided_error"])

guided_case = st.session_state.get("guided_case")
if guided_case:
    diagnosis = guided_case["diagnosis"]
    st.header("3. DIAGNOSIS")
    st.text(diagnosis["summary"])
    if not diagnosis["likely_causes"]:
        st.info("No likely cause was identified from the supplied text.")
    for index, cause in enumerate(diagnosis["likely_causes"], start=1):
        with st.container(border=True):
            st.subheader(f"Possible cause {index} · {cause['confidence']:.0%} confidence")
            st.caption("AI suspicion, not confirmed — this is not a verified finding.")
            st.text(cause["cause"])
            if cause["evidence"]:
                st.markdown("**Evidence from the redacted input**")
                for excerpt in cause["evidence"]:
                    st.code(excerpt)
            else:
                st.info("No direct evidence excerpt was supplied; confidence is only a hypothesis.")
            st.markdown("**Missing information**")
            st.text(", ".join(cause["missing_information"]) or "None listed.")
            st.markdown("**Safe read-only check**")
            st.text(cause["safe_read_only_check"])

    st.header("4. SOLUTIONS")
    for option in diagnosis["solutions"]:
        with st.container(border=True):
            st.markdown(f"**{option['id']} · {option['title']}**")
            st.text(option["approach"])
            st.caption(f"Mapped existing strategy: {option['strategy_id']}")
            st.text("Pros: " + "; ".join(option["pros"]))
            st.text("Cons: " + "; ".join(option["cons"]))
            st.text(
                f"Effort: {option['effort']} · Downtime: {option['downtime']} · "
                f"Data-loss risk: {option['data_loss_risk']}"
            )
            st.text("Rollback approach: " + option["rollback"])

    testing = guided_case["testing"]
    st.header("5. TESTING")
    st.subheader(f"Status: {testing['status']}")
    status_badge = _badge_html(
        testing["status"],
        COLORS.get(testing["status"], COLORS["UNCERTAIN"]),
    )
    label_badge = (
        _badge_html(testing["label"], AI_ADVICE_COLOR)
        if testing.get("label") == "AI advice, not tested"
        else _badge_html(testing.get("label", ""), "#1d4ed8")
    )
    st.markdown(status_badge + label_badge, unsafe_allow_html=True)
    st.caption(testing["label"])
    st.text(testing["message"])
    if testing["options"]:
        st.info(
            "The named fixed strategies were tested with existing sandbox checks and fixed "
            "rules. AI solution text was not executed."
        )
        for result in testing["options"]:
            with st.container(border=True):
                st.markdown(
                    _badge_html(
                        result["decision"],
                        COLORS.get(result["decision"], COLORS["UNCERTAIN"]),
                    )
                    + f" <strong>{result['option_id']} · Strategy {result['strategy_id']}</strong> "
                    f"· {result['duration_seconds']:.3f}s",
                    unsafe_allow_html=True,
                )
                st.dataframe(
                    [
                        {
                            "Check": check["id"],
                            "Status": check["status"].upper(),
                            "Evidence": check["detail"],
                        }
                        for check in result["checks"]
                    ],
                    width="stretch",
                    hide_index=True,
                )
    if testing["recommended_option_id"]:
        recommended_option = next(
            option
            for option in diagnosis["solutions"]
            if option["id"] == testing["recommended_option_id"]
        )
        st.success("Fixed rules select this tested option:")
        st.text(
            f"{recommended_option['id']} · {recommended_option['title']}. "
            f"{testing['recommendation_reason']}"
        )
    elif testing.get("ai_suggested_option_id"):
        suggested_option = next(
            option
            for option in diagnosis["solutions"]
            if option["id"] == testing["ai_suggested_option_id"]
        )
        st.warning("AI advice, not tested; status is UNCERTAIN:")
        st.text(
            f"{suggested_option['id']} · {suggested_option['title']}. "
            f"{testing.get('ai_suggestion_reason', '')}"
        )
    else:
        st.warning(testing["recommendation_reason"])

    st.header("6. APPROVAL")
    options = diagnosis["solutions"]
    recommended_id = testing.get("recommended_option_id") or testing.get(
        "ai_suggested_option_id"
    )
    default_option_index = next(
        (
            index
            for index, option in enumerate(options)
            if option["id"] == recommended_id
        ),
        0,
    )
    selected_option_id = st.selectbox(
        "Choose an option to approve",
        [option["id"] for option in options],
        index=default_option_index,
        format_func=lambda option_id: next(
            f"{option['id']} · {option['title']}"
            for option in options
            if option["id"] == option_id
        ),
        key="guided_option_choice",
    )
    if testing["status"] != "GO" or selected_option_id != testing.get(
        "recommended_option_id"
    ):
        st.warning(
            "Approval does not change an UNCERTAIN/NO-GO result or make an untested option safe. "
            "Review the evidence and accept responsibility before requesting a guide."
        )
    justification = st.text_area(
        "Approval justification",
        max_chars=MAX_JUSTIFICATION_CHARS,
        key="guided_approval_justification",
    )
    if st.button("Approve option and request guide", key="guided_approve"):
        try:
            redacted_justification = prepare_user_text(
                justification,
                limit=MAX_JUSTIFICATION_CHARS,
            )
        except GuidedAssistantError as exc:
            st.error(str(exc))
        else:
            approval = {
                "approved": True,
                "option_id": selected_option_id,
                "justification": redacted_justification,
                "approved_at": datetime.now(timezone.utc)
                .isoformat(timespec="seconds")
                .replace("+00:00", "Z"),
                "test_status_at_approval": testing["status"],
            }
            guided_case["approval"] = approval
            guide, guide_error = generate_approved_guide(guided_case, approval)
            guided_case["guide"] = guide
            guided_case["guide_error"] = guide_error
            st.session_state["guided_case"] = guided_case
            st.rerun()

    st.header("7. GUIDE")
    approval = guided_case.get("approval")
    if not approval:
        st.info("A change checklist and assistant chat are available only after approval.")
    elif guided_case.get("guide"):
        guide = guided_case["guide"]
        st.text(guide["scope"])
        st.markdown("**Back up first**")
        for backup in guide["backups"]:
            st.text(f"- {backup}")
        for index, step in enumerate(guide["steps"], start=1):
            st.text(f"{index}. Change: {step['change']}")
            st.text(f"Expected result: {step['expected_result']}")
            st.text(f"Verify: {step['verification']}")
            st.text(f"Rollback: {step['rollback']}")
    elif guided_case.get("guide_error"):
        st.warning(guided_case["guide_error"])
        if st.button("Retry approved guide", key="guided_retry_guide"):
            guide, guide_error = generate_approved_guide(guided_case, approval)
            guided_case["guide"] = guide
            guided_case["guide_error"] = guide_error
            st.session_state["guided_case"] = guided_case
            st.rerun()

    if approval:
        st.subheader("Ask the approved-guide assistant")
        st.caption(
            "It can explain current findings, test results, and the approved guide. "
            "It cannot change the decision, approve changes, or execute text."
        )
        chat_question = st.text_area(
            "Your question",
            max_chars=MAX_CHAT_CHARS,
            key="guided_chat_question",
        )
        if st.button("Ask assistant", key="guided_chat_send"):
            try:
                redacted_question = prepare_user_text(
                    chat_question,
                    limit=MAX_CHAT_CHARS,
                )
            except GuidedAssistantError as exc:
                st.error(str(exc))
            else:
                answer, chat_error = answer_chat(
                    redacted_question,
                    guided_case,
                    approval,
                    guided_case.get("guide"),
                )
                if chat_error:
                    st.error(chat_error)
                elif answer:
                    guided_case.setdefault("chat", []).extend(
                        [
                            {"role": "user", "text": redacted_question},
                            {"role": "assistant", "text": answer},
                        ]
                    )
                    st.session_state["guided_case"] = guided_case
                    st.rerun()
        for message in guided_case.get("chat", []):
            st.text(
                f"{'You' if message['role'] == 'user' else 'Assistant'}: "
                f"{message['text']}"
            )

    st.header("7. REPORT")
    st.download_button(
        "Download guided security report",
        data=export_guided_report_markdown(guided_case),
        file_name="niko-guided-security-report.md",
        mime="text/markdown",
        key="guided_report_download",
    )

st.divider()
with st.expander("Existing fixed-strategy dashboard (legacy view)", expanded=False):
    show_existing_dashboard = st.checkbox(
        "Open existing fixed-strategy dashboard",
        value=False,
    )
if not show_existing_dashboard:
    st.stop()

st.subheader("Existing recovery analysis")
report_path = st.session_state.get("incident_report_path")
report, source, load_error = load_report(report_path)
with st.sidebar.expander("Existing fixed-strategy controls", expanded=False):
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
    run_locked = bool(st.session_state.get("niko_run_in_progress"))
    if run_locked:
        st.info("A recovery run is already in progress for this session.")
    if st.button("Run incident", type="primary", width="stretch", disabled=run_locked):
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
            st.session_state["niko_run_in_progress"] = True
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
            spinner_msg = (
                "Running slow demo simulation in isolated sandbox (~40 seconds)..."
                if slow_demo
                else "Running recovery simulation and checks in isolated sandbox..."
            )
            try:
                with st.spinner(spinner_msg):
                    result = subprocess.run(
                        command,
                        cwd=ROOT,
                        env=_subprocess_env_with_secrets(),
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
            finally:
                st.session_state["niko_run_in_progress"] = False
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
        strategy_source = strategy.get("source")
        if strategy_source:
            rationale_origin = "rules-generated" if strategy_source == "rules" else "AI-generated"
            col.caption(f"Source: {strategy_source} · {rationale_origin} rationale")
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
