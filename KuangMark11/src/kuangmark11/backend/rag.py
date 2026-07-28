"""
kuangmark11.backend.rag - SOFT retrieval augmentation.

"Soft" means: if indexes + numpy + Ollama embeddings are present, queries get
grounded in the right domain docs; if anything is missing, retrieval returns
nothing and the LLM answers ungrounded rather than erroring. Never a hard dep.

Reuses the multi-KB index layout from the local-ai tooling: index/<kb>/index.npz
+ chunks.json. numpy is an optional extra ([rag]).
"""
from __future__ import annotations

import json
import os
import urllib.request


class RAG:
    def __init__(self, index_dir="./index", ollama_url="http://127.0.0.1:11434",
                 embed_model="nomic-embed-text"):
        self.index_dir = index_dir
        self.ollama_url = ollama_url.rstrip("/")
        self.embed_model = embed_model
        self._np = None
        try:
            import numpy as np  # optional
            self._np = np
        except Exception:
            self._np = None

    def enabled(self) -> bool:
        return self._np is not None and os.path.isdir(self.index_dir)

    def _embed(self, text: str):
        body = json.dumps({"model": self.embed_model, "prompt": text}).encode()
        req = urllib.request.Request(self.ollama_url + "/api/embeddings", data=body,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return self._np.array(json.loads(r.read())["embedding"], dtype="float32")
        except Exception:
            return None

    def _kbs(self) -> list[str]:
        if not os.path.isdir(self.index_dir):
            return []
        out = []
        for d in sorted(os.listdir(self.index_dir)):
            if os.path.exists(os.path.join(self.index_dir, d, "index.npz")):
                out.append(d)
        return out

    def retrieve(self, query: str, kb: str | None = None, k: int = 4) -> str:
        """Return a context string (possibly empty). Soft: never raises."""
        if not self.enabled():
            return ""
        qv = self._embed(query)
        if qv is None:
            return ""
        qv = qv / (self._np.linalg.norm(qv) + 1e-9)
        kbs = [kb] if kb else self._kbs()
        pooled = []
        for name in kbs:
            base = os.path.join(self.index_dir, name)
            try:
                vecs = self._np.load(os.path.join(base, "index.npz"))["vectors"]
                chunks = json.load(open(os.path.join(base, "chunks.json")))
            except Exception:
                continue
            sims = vecs @ qv
            for i in self._np.argsort(-sims)[:k]:
                pooled.append((float(sims[i]), name, chunks[int(i)]))
        pooled.sort(key=lambda x: -x[0])
        parts = [f"[{name}:{c['source']}]\n{c['text']}" for _, name, c in pooled[:k]]
        return "\n\n".join(parts)
