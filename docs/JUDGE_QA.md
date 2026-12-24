# Judge Q&A

1. **What is real, and what is simulated?**  
   The incident is simulated: the demo corrupts only a database file in its local sandbox. Recovery operations such as copying snapshots, replaying the JSONL journal, patching the lockfile, restoring policies, and running checks execute against local sandbox copies. The advisory examples and sample npm inventory are synthetic.

2. **What evidence informs a strategy decision?**
   NIKO evaluates service health, dependency patch status, transaction integrity, access policies, trusted manifest availability, and configured recovery objectives.

3. **How does `UNCERTAIN` work?**  
   The deterministic decision rules return `UNCERTAIN` when a required check is missing or has status `error`. For example, `c_manifest_missing` cannot verify the trusted manifest and transaction integrity, so the demo does not treat the evidence as a pass or as a proven failure.

4. **Why use AI only to explain results?**  
   Recovery decisions are deterministic and based on configured checks. The optional Gemini explanation may restate evidence from the report, but it cannot choose a strategy, change a decision, or add facts. Without a configured service, the deterministic explanation is used.

5. **How is an incident description used?**
   The title and description are labels shown in the report. They are never executed or interpreted. Only faults selected from the validated fixed list alter the simulation.

6. **How does NIKO reach a decision?**
   Fixed decision rules evaluate the results of the configured checks for each strategy. The title and description do not affect those results, and optional explanations cannot change the decision.

7. **Does `GO` guarantee that production recovery is safe?**  
   No. `GO` means only that the configured checks passed for that report. A human approval is still required, and the demo does not perform production cutover.

8. **Which capabilities are outside NIKO's current scope?**
   NIKO evaluates a local sandbox recovery using deterministic checks and records a human decision. This MVP does not schedule backups, provision recovery infrastructure, or perform production cutover.

9. **What would come next?**  
   A future version could add more recovery scenarios and carefully scoped integrations with real infrastructure, while keeping approvals and evidence review explicit. Those integrations and production controls are not implemented in this MVP.

10. **Does the demo connect to a real shop or customer system?**  
    No. The application and demo data are local, and scenario work happens inside the project sandbox. No external or customer system is accessed.

11. **Are the RTO and RPO production commitments?**  
    No. The demo uses thresholds of 60 seconds for RTO and 300 seconds for RPO. Its `rto_met` and `rpo_met` checks report whether the simulated strategy meets those configured values; they are not service-level guarantees.

12. **Does the demo run malware or exploit the vulnerable dependency?**  
    No. It simulates an incident by corrupting a local database file. The dependency advisory data is synthetic, and the sample npm inventory is analyzed rather than installed. The demo does not execute an exploit.
