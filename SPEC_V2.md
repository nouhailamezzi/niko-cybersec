# Optional Report Additions

Every section below is optional so reports written before these features remain valid. Existing report fields and decision behavior are unchanged. The additions describe demo-seed analysis only; they do not represent checks on an external production system.

```json
{
  "restore_points": {
    "retention_minutes": 60,
    "items": [
      {
        "id": "snapshot-id",
        "age_minutes": 15,
        "clean": true,
        "checks": [{"id": "service_health", "status": "pass"}],
        "selected": true,
        "reason": "Most recent restore point passing all required checks."
      }
    ],
    "selected_id": "snapshot-id",
    "warning": null
  },
  "version_options": {
    "package": "vulnerable-lib",
    "current": "1.0.0",
    "options": [
      {
        "kind": "roll_forward",
        "version": "1.2.1",
        "service_health": "pass",
        "patch_present": "pass",
        "detail": "Option validation detail."
      }
    ],
    "recommended": "roll_forward",
    "reason": "Option selection reason."
  },
  "sbom": {
    "format": "CycloneDX-1.5",
    "ecosystems": ["pypi", "npm"],
    "components": [
      {
        "name": "example-package",
        "version": "1.0.0",
        "ecosystem": "pypi",
        "purl": "pkg:pypi/example-package@1.0.0",
        "vulnerable": false,
        "advisory_id": null,
        "fixed_version": null
      }
    ],
    "summary": {"total": 1, "vulnerable": 0},
    "cyclonedx": {
      "bomFormat": "CycloneDX",
      "specVersion": "1.5",
      "version": 1,
      "components": [
        {
          "type": "library",
          "name": "example-package",
          "version": "1.0.0",
          "purl": "pkg:pypi/example-package@1.0.0",
          "properties": [
            {"name": "niko:ecosystem", "value": "pypi"},
            {"name": "niko:vulnerable", "value": "false"}
          ]
        }
      ]
    }
  },
  "impact": {
    "nodes": [
      {
        "id": "policy_orders",
        "type": "policy",
        "label": "Access policy /orders",
        "status": "pass"
      },
      {
        "id": "activity_catalog",
        "type": "business_activity",
        "label": "Catalog",
        "status": "pass"
      },
      {
        "id": "activity_checkout",
        "type": "business_activity",
        "label": "Checkout",
        "status": "pass"
      }
    ],
    "edges": [
      {"from": "policy_orders", "to": "activity_catalog", "type": "authorizes"},
      {"from": "policy_orders", "to": "activity_checkout", "type": "authorizes"}
    ],
    "failures": [
      {
        "failed": "policy_orders",
        "affected": ["activity_catalog", "activity_checkout"],
        "business_impact": "Catalog, Checkout depend on Access policy /orders."
      }
    ],
    "spof": []
  },
  "continuity": {
    "source": "dashboard/services.json",
    "strategies": [
      {
        "strategy": "C",
        "services": [
          {
            "service": "catalog",
            "status": "fully",
            "required_checks": ["service_health", "patch_present"],
            "failed_checks": [],
            "reason": "All required checks passed."
          }
        ]
      }
    ]
  },
  "blindspot": {
    "observed_not_declared": ["demo-seed-unlisted-library"],
    "declared_not_observed": [],
    "spof": []
  },
  "authorization_tests": {
    "items": [
      {
        "endpoint": "/admin/export",
        "role": "viewer",
        "expected_status": 403,
        "actual_status": 403,
        "status": "pass"
      }
    ],
    "summary": {"total": 1, "passed": 1, "failed": 0}
  },
  "constraints": {
    "source": "data/constraints.json",
    "items": [{"id": "patch_present", "critical": true, "enabled": true}]
  },
  "rollback_plan": {
    "for": "C",
    "steps": ["Restore the prior sandbox snapshot."]
  }
}
```

Human approval records may add these fields to `reports/approvals.json`:

```json
{
  "justification": "Operator-provided reason for the decision.",
  "report_sha256": "sha256 of the exact report bytes used for approval",
  "approved_at": "UTC ISO-8601 timestamp"
}
```
