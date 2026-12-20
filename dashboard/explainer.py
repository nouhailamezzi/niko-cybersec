"""Evidence-bound explanations with deterministic offline fallback."""

import hashlib
import json
import os
from pathlib import Path

CACHE = Path(__file__).parent / ".cache"
DEFAULT_MODEL = "gemini-3.5-flash-lite"
PROMPT_VERSION = "evidence-only-v1"


def _template(strategy):
    try:
        if not isinstance(strategy, dict):
            return "Explanation unavailable; strategy report is invalid."
        checks = strategy.get("checks", [])
        if not isinstance(checks, list):
            checks = []
        failed = [check for check in checks if isinstance(check, dict) and check.get("status") != "pass"]
        details = "; ".join(
            f"{check.get('id', 'unknown')} is {check.get('status', 'missing')}: "
            f"{check.get('detail', 'no detail recorded')}"
            for check in failed
        ) or "All listed checks passed."
        name = strategy.get("name", strategy.get("id", "Strategy"))
        decision = strategy.get("decision", "UNCERTAIN")
        return f"{name} is {decision}. {details}"
    except Exception:
        return "Explanation unavailable; report evidence could not be formatted."


def explain(strategy: dict) -> tuple[str, str]:
    fallback = _template(strategy)
    if not isinstance(strategy, dict):
        return fallback, "template"

    try:
        raw = json.dumps(strategy, sort_keys=True, ensure_ascii=False)
        cache_key = json.dumps(
            {"version": PROMPT_VERSION, "strategy": strategy},
            sort_keys=True,
            ensure_ascii=False,
        )
        cache_file = CACHE / (hashlib.sha256(cache_key.encode()).hexdigest() + ".json")
        if cache_file.is_file():
            cached = json.loads(cache_file.read_text(encoding="utf-8"))
            decision = str(strategy.get("decision", "UNCERTAIN"))
            if (
                isinstance(cached, dict)
                and isinstance(cached.get("text"), str)
                and cached.get("source") in ("gemini", "template")
                and decision in cached["text"]
            ):
                return cached["text"], cached["source"]

        api_key = os.getenv("GEMINI_API_KEY")
        if not api_key:
            return fallback, "template"

        from google import genai

        client = genai.Client(api_key=api_key)
        model = os.getenv("GEMINI_MODEL", DEFAULT_MODEL)
        prompt = (
            "Restate only evidence explicitly present in this report. Never invent or infer facts. "
            "Never change, qualify, or recommend a different decision. Include the exact decision "
            "shown in the report. If evidence is missing, say so. Use at most two sentences.\n"
            f"Report JSON: {raw}"
        )
        response = client.models.generate_content(model=model, contents=prompt)
        text = response.text if response else None
        decision = str(strategy.get("decision", "UNCERTAIN"))
        if not isinstance(text, str) or not text.strip() or decision not in text:
            return fallback, "template"

        text = text.strip()
        CACHE.mkdir(parents=True, exist_ok=True)
        cache_file.write_text(
            json.dumps({"text": text, "source": "gemini"}),
            encoding="utf-8",
        )
        return text, "gemini"
    except Exception:
        return fallback, "template"
