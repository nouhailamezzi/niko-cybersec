# Dashboard runbook integration notes

These are instructions for the dashboard owner; this change does not edit `dashboard/app.py`.

1. In `dashboard/app.py`, add `from niko.runbook import generate_runbook` beside the existing `niko.report_export` import near the top of the file.
2. The current decision-report download is rendered under `st.subheader("Human approval")`, where `report_download = export_report_markdown(report)` is passed to `st.download_button`. Add a second download button immediately after that existing button. Call `generate_runbook(report)` with the already loaded report dictionary:

   ```python
   st.download_button(
       "Download recovery runbook",
       data=generate_runbook(report),
       file_name=f"{report.get('scenario', 'scenario')}-recovery-runbook.md",
       mime="text/markdown",
   )
   ```

3. Keep the button available when `report["recommended"]` is `None`. The runbook function renders the no-approved-recovery message and evidence limits for that case; it does not initiate recovery.

**Test idea:** add a focused dashboard test that loads a report produced by the real CLI into the dashboard and verifies the second download button is present, uses the scenario-based recovery-runbook filename, and its Markdown contains the recommendation and ordered steps from `generate_runbook(report)`. Repeat with `c_manifest_missing` and verify the downloaded Markdown says no recovery is approved and does not contain recovery steps.
