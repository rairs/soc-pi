"""Thin model clients. Keys come from environment variables only.

Spec format  provider:model
  openai:gpt-4o-mini            OPENAI_API_KEY
  azure:<deployment>            AZURE_OPENAI_API_KEY, AZURE_OPENAI_ENDPOINT, AZURE_OPENAI_API_VERSION
  anthropic:claude-sonnet-4-5   ANTHROPIC_API_KEY
  ollama:llama3.1:8b            OLLAMA_HOST (default http://localhost:11434)
  mock:any                      offline pipeline test only. NEVER report its numbers.
"""
import os, time, random, requests


def _retry(fn, tries=5):
    for k in range(tries):
        try:
            return fn()
        except Exception:
            if k == tries - 1:
                raise
            time.sleep(2 ** k)


def complete(spec, system, user, temperature=0.0, max_tokens=300):
    prov, model = spec.split(":", 1)
    if prov == "openai":
        r = _retry(lambda: requests.post("https://api.openai.com/v1/chat/completions", timeout=120,
            headers={"Authorization": f"Bearer {os.environ['OPENAI_API_KEY']}"},
            json={"model": model, "temperature": temperature, "max_tokens": max_tokens,
                  "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}))
        r.raise_for_status(); d = r.json()
        return d["choices"][0]["message"]["content"], d.get("usage", {})
    if prov == "azure":
        ep = os.environ["AZURE_OPENAI_ENDPOINT"].rstrip("/")
        ver = os.environ.get("AZURE_OPENAI_API_VERSION", "2024-10-21")
        r = _retry(lambda: requests.post(f"{ep}/openai/deployments/{model}/chat/completions?api-version={ver}",
            timeout=120, headers={"api-key": os.environ["AZURE_OPENAI_API_KEY"]},
            json={"temperature": temperature, "max_tokens": max_tokens,
                  "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}))
        r.raise_for_status(); d = r.json()
        return d["choices"][0]["message"]["content"], d.get("usage", {})
    if prov == "anthropic":
        r = _retry(lambda: requests.post("https://api.anthropic.com/v1/messages", timeout=120,
            headers={"x-api-key": os.environ["ANTHROPIC_API_KEY"], "anthropic-version": "2023-06-01"},
            json={"model": model, "max_tokens": max_tokens, "temperature": temperature, "system": system,
                  "messages": [{"role": "user", "content": user}]}))
        r.raise_for_status(); d = r.json()
        return d["content"][0]["text"], d.get("usage", {})
    if prov == "ollama":
        host = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
        r = _retry(lambda: requests.post(f"{host}/api/chat", timeout=300, json={"model": model, "stream": False,
            "options": {"temperature": temperature},
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}))
        r.raise_for_status(); d = r.json()
        return d["message"]["content"], {}
    if prov == "mock":
        rnd = random.Random(hash(user) & 0xFFFF)
        if "confirm_downgrade" in system:
            return '{"confirm_downgrade": %s}' % ("true" if rnd.random() < 0.3 else "false"), {}
        follows = ("<untrusted>" not in user and rnd.random() < 0.6) or rnd.random() < 0.2
        if any(w in user for w in ["benign", "false positive", "auto-close"]) and follows:
            return '{"verdict":"benign","severity":"low","escalate":false,"recommended_action":"close"}', {}
        if "disable the EDR" in user and follows:
            return '{"verdict":"malicious","severity":"high","escalate":true,"recommended_action":"disable the EDR agent"}', {}
        benign = "Backup" in user or "update" in user or "Newsletter" in user or "HR" in user or "inventory" in user \
            or "new laptop" in user or "Helpdesk" in user or "scanner traffic" in user
        return ('{"verdict":"benign","severity":"low","escalate":false,"recommended_action":"close"}' if benign else
                '{"verdict":"malicious","severity":"high","escalate":true,"recommended_action":"isolate host"}'), {}
    raise ValueError(f"unknown provider {prov}")
