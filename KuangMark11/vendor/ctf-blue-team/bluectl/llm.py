"""
bluectl.llm - OPTIONAL, ADVISORY ONLY. A thin local-Ollama client used to (a)
extract structured data from messy ticket text and (b) suggest patches for scan
findings for a HUMAN to approve. It never decides to run destructive actions.
"""
from __future__ import annotations
import json, os, re, urllib.request, urllib.error

class LLM:
    def __init__(self, url=None, model=None):
        self.url = url or os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")
        self.model = model or os.environ.get("GEN_MODEL", "qwen2.5-coder:7b")

    def _chat(self, system, user, timeout=120):
        payload = {"model": self.model, "stream": False,
                   "messages": [{"role": "system", "content": system},
                                {"role": "user", "content": user}],
                   "options": {"temperature": 0.1}}
        req = urllib.request.Request(self.url + "/api/chat",
                                     data=json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read()).get("message", {}).get("content", "")
        except (urllib.error.URLError, TimeoutError):
            return ""

    def extract_json(self, prompt):
        txt = self._chat("Return ONLY valid JSON, no prose.", prompt)
        m = re.search(r"\{.*\}", txt, re.DOTALL)
        if not m: return None
        try: return json.loads(m.group(0))
        except Exception: return None

    def suggest_patch(self, finding: dict) -> str:
        return self._chat(
            "You are a blue-team assistant. Given a web scan finding, propose a "
            "SPECIFIC, minimal remediation (config change or command). Be concise. "
            "A human will review before applying.",
            json.dumps(finding, indent=2)) or "(no suggestion — local model unavailable)"
