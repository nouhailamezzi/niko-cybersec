# Manar implementation decisions

- The runbook is a pure Markdown renderer over the report dictionary. It does not rerun checks, alter decisions, or write back to the report.
- A null or unresolvable `recommended` value means no recovery is approved. The runbook reports explicit missing/error evidence from strategy reasons and checks; it does not invent an evidence requirement when the report records none.
- Strategy C's recovery order follows the implementation: restore the strategy snapshot, replay the journal, patch the vulnerable dependency, restore baseline policies, verify the checks, and obtain human approval. Other strategies get only the actions supported by their recorded name and checks.
- Optional sections are rendered only when their report section is present. The legacy test uses `fixtures/restricted_rto.json`, which predates the optional analysis sections.
- Continuity's `fully`, `degraded`, and `not_at_all` statuses are rendered as fully available, partially available, and not available, respectively.
- The BIA uses only the shop components, service mapping, checks, and 60-second RTO / 300-second RPO thresholds present in the repository. It makes no financial or incident-frequency estimates.
- Dashboard integration is documented for the dashboard owner; existing dashboard and CLI files remain unchanged.
