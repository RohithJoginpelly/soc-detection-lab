"""Free-tier LLM providers for evaluate.py. Standard library only.

Gemini (Google AI Studio), Groq and OpenRouter all speak the OpenAI-style
chat completions API, so one small adapter covers them. Keys come from the
environment and are never written anywhere.
"""
import json
import os
import time
import urllib.error
import urllib.request

PROVIDERS = {
    "gemini": ("https://generativelanguage.googleapis.com/v1beta/openai", "GEMINI_API_KEY"),
    "groq": ("https://api.groq.com/openai/v1", "GROQ_API_KEY"),
    "openrouter": ("https://openrouter.ai/api/v1", "OPENROUTER_API_KEY"),
}


def _call(url, key, payload=None):
    body = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(url, data=body, headers={
        "Authorization": f"Bearer {key}",
        "Content-Type": "application/json",
        "User-Agent": "soc-detection-lab",
    })
    with urllib.request.urlopen(req, timeout=180) as resp:
        return json.loads(resp.read())


def _key(provider):
    env = PROVIDERS[provider][1]
    key = os.environ.get(env)
    if not key:
        raise SystemExit(f"Set {env} first (see the README).")
    return key


def list_models(provider):
    base, _ = PROVIDERS[provider]
    try:
        out = _call(base + "/models", _key(provider))
    except urllib.error.HTTPError as e:
        raise SystemExit(f"{provider} API error {e.code}: {e.read().decode(errors='replace')[:400]}")
    return sorted(m["id"] for m in out.get("data", []))


def make_llm(provider, model, pause=2.0, attempts=4):
    """Return llm(system, user) -> text. Waits between calls and retries rate limits."""
    base, _ = PROVIDERS[provider]
    key = _key(provider)

    def llm(system, user):
        payload = {"model": model, "temperature": 0, "max_tokens": 4096,
                   "messages": [{"role": "system", "content": system},
                                {"role": "user", "content": user}]}
        for n in range(attempts):
            try:
                out = _call(base + "/chat/completions", key, payload)
                time.sleep(pause)
                return out["choices"][0]["message"].get("content") or ""
            except urllib.error.HTTPError as e:
                if e.code in (429, 500, 502, 503) and n < attempts - 1:
                    time.sleep(5 * (n + 1))
                    continue
                raise SystemExit(f"{provider} API error {e.code}: {e.read().decode(errors='replace')[:300]}")
            except (TimeoutError, urllib.error.URLError) as e:
                if n < attempts - 1:
                    time.sleep(5 * (n + 1))
                    continue
                raise SystemExit(f"{provider} did not answer after {attempts} tries ({e}). Try a smaller model or check your network.")
    return llm
