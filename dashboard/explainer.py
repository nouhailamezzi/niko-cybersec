"""Evidence-bound explanations with deterministic offline fallback."""
import hashlib, json, os
from pathlib import Path
CACHE = Path(__file__).parent / ".cache"
def _template(strategy):
    failed = [c for c in strategy.get("checks", []) if c.get("status") != "pass"]
    details = "; ".join(f"{c.get('id', 'unknown')} is {c.get('status', 'missing')}: {c.get('detail', 'no detail recorded')}" for c in failed) or "All listed checks passed."
    return f"{strategy.get('name', strategy.get('id', 'Strategy'))} is {strategy.get('decision', 'UNCERTAIN')}. {details}"
def explain(strategy: dict) -> tuple[str, str]:
    try:
        raw = json.dumps(strategy, sort_keys=True, ensure_ascii=False)
        cache_file = CACHE / (hashlib.sha256(raw.encode()).hexdigest() + ".json")
        if cache_file.is_file():
            cached = json.loads(cache_file.read_text(encoding="utf-8"))
            if isinstance(cached.get("text"), str) and cached.get("source") in ("gemini", "template"):
                return cached["text"], cached["source"]
        fallback = _template(strategy)
        api_key = os.getenv("GEMINI_API_KEY")
        if not api_key: return fallback, "template"
        try:
            from google import genai
            client = genai.Client(api_key=api_key)
            model = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
            prompt = ("Explain this recovery strategy using only facts and exact decision in the JSON. Do not infer causes, add facts, recommend a different decision, or change the decision. If evidence is missing, say so. Keep it to two sentences. JSON: " + raw)
            text = client.models.generate_content(model=model, contents=prompt).text
            if not text or strategy.get("decision", "UNCERTAIN") not in text: return fallback, "template"
            CACHE.mkdir(parents=True, exist_ok=True)
            cache_file.write_text(json.dumps({"text": text, "source": "gemini"}), encoding="utf-8")
            return text, "gemini"
        except Exception: return fallback, "template"
    except Exception: return _template(strategy), "template"
