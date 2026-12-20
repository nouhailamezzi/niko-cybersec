# Demo script (about 2:40)

**0:00–0:25 · Problem** — “A service can answer health checks and still be unsafe. NIKO checks integrity, patch state, and access policy before recovery.”

**0:25–0:55 · Default** — Open the dashboard and run `default`. Point out that fixture results are labeled as sample data if the backend is not connected.

**0:55–1:25 · A and B** — A is quick and healthy, but its pinned dependency is vulnerable. B is patched and healthy, but confirmed orders are missing and checkout policy is disabled. Both are NO-GO.

**1:25–1:50 · C** — C passes all listed checks and is GO. Explain that this means configured evidence passed, not that recovery is guaranteed.

**1:50–2:10 · Uncertain** — Run `c_manifest_missing`. Missing trusted evidence produces UNCERTAIN instead of a guess.

**2:10–2:30 · Human approval** — Show the recommended strategy and record an approval or rejection. This decision is saved locally.

**2:30–2:40 · Close** — “NIKO makes recovery evidence visible. The operator remains accountable for the final decision.”
