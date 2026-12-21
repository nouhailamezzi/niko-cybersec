# Planned AI planner — Judge Q&A

**To verify against `feature/ai-planner`.** These answers describe the intended design, not a claim that the planner is implemented or validated on this branch.

1. **What does the AI planner do?**
   It proposes a plan using only a fixed list of allowed recovery actions.

2. **Does AI decide whether recovery is safe?**
   No. Fixed deterministic rules evaluate the checks and decide the recovery status.

3. **Can the planner execute free-text instructions?**
   No. User text is treated as input for interpretation only; it is never executed as a command or action.

4. **What if the AI service is unavailable?**
   A deterministic rules planner provides the fallback plan.

5. **How is the AI proposal kept within scope?**
   The proposed plan must select from predefined actions and be checked against the fixed rules before it is shown.

6. **Can the AI override a failed or missing check?**
   No. A suggestion cannot turn a failed or unverified check into a pass or change the rules-based decision.
