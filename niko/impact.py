"""NetworkX dependency graph and deterministic failure-propagation analysis."""

from __future__ import annotations

from typing import Any

import networkx as nx

_ACTIVITIES = {
    "activity_catalog": "Catalog",
    "activity_checkout": "Checkout",
    "activity_admin_export": "Admin export",
}

_POLICY_NODES = (
    ("policy_orders", "/orders"),
    ("policy_admin_export", "/admin/export"),
)


def _status_for_check(checks: dict[str, dict[str, Any]], check_id: str) -> str:
    check = checks.get(check_id)
    if check is None:
        return "error"
    status = check.get("status")
    return status if status in {"pass", "fail", "error"} else "error"


def _policy_status(
    checks: dict[str, dict[str, Any]],
    endpoint: str,
) -> str:
    check = checks.get("policies_conformant")
    if check is None:
        return "error"
    status = check.get("status")
    if status == "pass":
        return "pass"
    if status == "error":
        return "error"
    if status != "fail":
        return "error"

    differences = check.get("evidence", {}).get("differences", [])
    for difference in differences:
        if difference.get("endpoint") == endpoint:
            return "fail"
    return "pass" if differences else "error"


def build_impact(checks_list: list[dict[str, Any]]) -> dict[str, Any]:
    """Derive C's component states and calculate affected dependents for each node."""
    checks = {str(check["id"]): check for check in checks_list}
    graph = nx.DiGraph()

    nodes = [
        {
            "id": "shop_database",
            "type": "database",
            "label": "Shop SQLite database",
            "status": _status_for_check(checks, "transactions_intact"),
        },
        {
            "id": "python_dependencies",
            "type": "dependency",
            "label": "Pinned Python runtime dependencies",
            "status": _status_for_check(checks, "patch_present"),
        },
        {
            "id": "shop_service",
            "type": "service",
            "label": "NIKO mini shop API",
            "status": _status_for_check(checks, "service_health"),
        },
    ]
    for node_id, endpoint in _POLICY_NODES:
        nodes.append(
            {
                "id": node_id,
                "type": "policy",
                "label": f"Access policy {endpoint}",
                "status": _policy_status(checks, endpoint),
            }
        )
    nodes.extend(
        {
            "id": activity_id,
            "type": "business_activity",
            "label": activity_name,
            "status": "pass",
        }
        for activity_id, activity_name in _ACTIVITIES.items()
    )

    graph.add_nodes_from((node["id"], node) for node in nodes)
    edges = [
        {"from": "shop_database", "to": "shop_service", "type": "requires"},
        {"from": "python_dependencies", "to": "shop_service", "type": "requires"},
        {"from": "shop_service", "to": "activity_catalog", "type": "serves"},
        {"from": "shop_service", "to": "activity_checkout", "type": "serves"},
        {"from": "shop_service", "to": "activity_admin_export", "type": "serves"},
        {"from": "policy_orders", "to": "activity_catalog", "type": "authorizes"},
        {"from": "policy_orders", "to": "activity_checkout", "type": "authorizes"},
        {
            "from": "policy_admin_export",
            "to": "activity_admin_export",
            "type": "authorizes",
        },
    ]
    graph.add_edges_from(
        (edge["from"], edge["to"], {"type": edge["type"]}) for edge in edges
    )

    for activity_id in _ACTIVITIES:
        ancestors = nx.ancestors(graph, activity_id)
        statuses = [graph.nodes[node_id]["status"] for node_id in ancestors]
        graph.nodes[activity_id]["status"] = (
            "error"
            if "error" in statuses
            else "fail" if "fail" in statuses else "pass"
        )

    nodes = [graph.nodes[node_id] for node_id in graph]
    labels = {node["id"]: node["label"] for node in nodes}
    failures: list[dict[str, Any]] = []
    activity_ids = set(_ACTIVITIES)
    for node in nodes:
        failed = node["id"]
        affected = sorted(nx.descendants(graph, failed))
        impacted_activities = sorted(activity_ids.intersection(affected))
        if failed in activity_ids:
            impacted_activities.append(failed)
        activity_labels = [labels[activity_id] for activity_id in impacted_activities]
        if activity_labels:
            activity_names = " and ".join(activity_labels)
            verb = "is" if len(activity_labels) == 1 else "are"
            impact_text = f"{activity_names} {verb} affected if {labels[failed]} fails."
        else:
            impact_text = f"No mapped business activity depends on {labels[failed]}."
        failures.append(
            {
                "failed": failed,
                "affected": affected,
                "business_impact": impact_text,
            }
        )

    spof = sorted(
        node_id
        for node_id, node_data in graph.nodes(data=True)
        if node_data["type"] != "business_activity"
        and activity_ids.issubset(nx.descendants(graph, node_id))
    )
    return {
        "nodes": nodes,
        "edges": edges,
        "failures": failures,
        "spof": spof,
    }
