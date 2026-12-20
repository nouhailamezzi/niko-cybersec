# Judge Q&A

1. **What is real, and what is simulated?**  
   The incident is simulated: the demo corrupts only a database file in its local sandbox. Recovery operations such as copying snapshots, replaying the JSONL journal, patching the lockfile, restoring policies, and running checks execute against local sandbox copies. The advisory examples and sample npm inventory are synthetic.

2. **Why not just use health checks?**  
   A health check can show that the service starts, but it does not establish that confirmed orders are intact, the dependency is patched, or access policies match the baseline. NIKO combines service health with those configured recovery checks.

3. **How does `UNCERTAIN` work?**  
   The deterministic decision rules return `UNCERTAIN` when a required check is missing or has status `error`. For example, `c_manifest_missing` cannot verify the trusted manifest and transaction integrity, so the demo does not treat the evidence as a pass or as a proven failure.

4. **Why use AI only to explain results?**  
   Recovery decisions are deterministic and based on configured checks. The optional Gemini explanation may restate evidence from the report, but it cannot choose a strategy, change a decision, or add facts. Without a configured service, the deterministic explanation is used.

5. **How were the ground-truth labels chosen?**  
   The labels are hand-authored for the simulator's seeded and fault-injected recovery states, with reasons tied to executed checks. They cover 18 strategy outcomes across six scenarios; they are not learned labels or an independent production oracle. The comparison run reported baseline wrong 16, NIKO wrong 0, false blocks 0, and 1 unverifiable case. The `c_manifest_missing/C` outcome is labeled unverifiable because the missing trusted manifest prevents transaction integrity from being confirmed; it is not classified as either safe or unsafe.

6. **What are the limits of the experiment?**  
   It is a small, controlled local demo of one mini-shop and a set of simulated scenarios. It does not measure production recovery accuracy, service availability, financial loss, or real-world security outcomes.

7. **Does `GO` guarantee that production recovery is safe?**  
   No. `GO` means only that the configured checks passed for that report. A human approval is still required, and the demo does not perform production cutover.

8. **How does this relate to existing backup and deployment tools?**  
   NIKO demonstrates decision and evidence checks around a local recovery exercise. It is not a replacement for backup or deployment tooling, and it makes no claim that other tools lack recovery, validation, or safety features; their capabilities depend on the product and configuration.

9. **What would come next?**  
   A future version could add more recovery scenarios and carefully scoped integrations with real infrastructure, while keeping approvals and evidence review explicit. Those integrations and production controls are not implemented in this MVP.

10. **Does the demo connect to a real shop or customer system?**  
    No. The application and demo data are local, and scenario work happens inside the project sandbox. No external or customer system is accessed.

11. **Are the RTO and RPO production commitments?**  
    No. The demo uses thresholds of 60 seconds for RTO and 300 seconds for RPO. Its `rto_met` and `rpo_met` checks report whether the simulated strategy meets those configured values; they are not service-level guarantees.

12. **Does the demo run malware or exploit the vulnerable dependency?**  
    No. It simulates an incident by corrupting a local database file. The dependency advisory data is synthetic, and the sample npm inventory is analyzed rather than installed. The demo does not execute an exploit.
