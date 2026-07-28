"""
kuangmark11.backend.llm - local Ollama client (stdlib urllib, no hard deps).

Used by the console for queries and by cartridges advisorily. All local; degrades
gracefully to a clear message if Ollama isn't reachable.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request

SYSTEM = ("You are a blue-team assistant in a live defensive CTF. Answer with "
          "concrete commands/config, concisely. Verify-before-use is assumed.")


class LLM:
    def __init__(self, url="http://127.0.0.1:11434", model="qwen2.5-coder:7b"):
        self.url = url.rstrip("/")
        self.model = model

    def available(self) -> bool:
        try:
            with urllib.request.urlopen(self.url + "/api/tags", timeout=3) as r:
                return r.status == 200
        except Exception:
            return False

    def chat(self, prompt: str, system: str = SYSTEM, context: str = "",
             timeout: int = 300) -> str:
        user = (f"Context:\n{context}\n\nQuestion: {prompt}") if context else prompt
        payload = {"model": self.model, "stream": False,
                   "messages": [{"role": "system", "content": system},
                                {"role": "user", "content": user}],
                   "options": {"temperature": 0.2}}
        req = urllib.request.Request(
            self.url + "/api/chat", data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read()).get("message", {}).get("content", "").strip()
        except (urllib.error.URLError, TimeoutError) as e:
            return f"(local LLM unavailable at {self.url}: {e})"
