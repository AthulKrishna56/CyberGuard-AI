import json
import os
from typing import Dict, Any
import requests


def analyze_finding_with_ai(finding: Dict[str, Any]) -> Dict[str, Any]:
    """Analyze a normalized CyberGuard finding using Ollama (local) or Gemini (cloud)."""
    provider = os.getenv("AI_PROVIDER", "ollama").lower()
    prompt = (
        "You are a defensive cybersecurity analyst. Explain this finding in beginner-friendly "
        "language, state its potential impact, and give exact safe remediation and verification steps. "
        "Do not invent evidence. Return JSON with keys: finding_title, severity, "
        "plain_english_explanation, technical_explanation, potential_impact, evidence, "
        "recommended_fixes, verification_steps, priority.\n\n"
        f"Finding:\n{json.dumps(finding, indent=2)}"
    )

    if provider == "gemini":
        api_key = os.getenv("GEMINI_API_KEY", "")
        if not api_key:
            return {"error": "GEMINI_API_KEY is not set in .env."}
        try:
            from google import genai
            client = genai.Client(api_key=api_key)
            resp = client.models.generate_content(
                model=os.getenv("GEMINI_MODEL", "gemini-2.5-flash"),
                contents=prompt,
            )
            return {"provider": "gemini", "analysis": resp.text}
        except Exception as exc:
            return {"provider": "gemini", "error": str(exc)}

    base_url = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/")
    model = os.getenv("OLLAMA_MODEL", "qwen3:8b")
    try:
        res = requests.post(
            f"{base_url}/api/generate",
            json={"model": model, "prompt": prompt, "stream": False},
            timeout=60,
        )
        res.raise_for_status()
        return {"provider": "ollama", "model": model, "analysis": res.json().get("response", "")}
    except Exception as exc:
        return {"provider": "ollama", "error": f"Could not reach Ollama at {base_url}: {exc}"}