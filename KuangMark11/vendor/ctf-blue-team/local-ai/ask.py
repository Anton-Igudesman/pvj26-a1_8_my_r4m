#!/usr/bin/env python3
"""
ask.py - query your OFFLINE CTF RAG. Retrieves the most relevant chunks from the
index and asks a LOCAL Ollama model, grounded in those chunks.

Usage:
  python3 ask.py "how do I stop unauthorized zone transfers in BIND?"
  python3 ask.py --model qwen2.5-coder:14b "find LD_PRELOAD backdoors"
  python3 ask.py --interactive         # REPL

Env:
  OLLAMA_URL   default http://127.0.0.1:11434
  GEN_MODEL    default gpt-oss:20b       (set to whatever you pulled)
  EMBED_MODEL  default nomic-embed-text  (must match ingest.py)
"""
import sys, os, json, argparse, urllib.request, urllib.error
import numpy as np

OLLAMA = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")
GEN_MODEL = os.environ.get("GEN_MODEL", "gpt-oss:20b")
EMBED_MODEL = os.environ.get("EMBED_MODEL", "nomic-embed-text")

SYSTEM = (
    "You are an offline blue-team assistant for a live defensive CTF. Answer "
    "concretely and concisely with exact commands and config. Use ONLY the "
    "provided context when it is relevant; if the context does not cover it, say "
    "so and give your best general answer. Never invent file paths or flags."
)

def _post(path, payload, timeout=300):
    req = urllib.request.Request(OLLAMA + path, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())

def embed(text):
    for path, key in (("/api/embeddings", "prompt"), ("/api/embed", "input")):
        try:
            d = _post(path, {"model": EMBED_MODEL, key: text})
            if "embedding" in d: return d["embedding"]
            if "embeddings" in d: return d["embeddings"][0]
        except urllib.error.HTTPError:
            continue
        except urllib.error.URLError as e:
            sys.exit(f"Cannot reach Ollama at {OLLAMA} ({e}). Is 'ollama serve' running?")
    sys.exit("Embedding failed.")

def load_index(idx):
    v = np.load(os.path.join(idx, "index.npz"))["vectors"]
    chunks = json.load(open(os.path.join(idx, "chunks.json")))
    return v, chunks

def retrieve(q, vectors, chunks, k=5):
    qv = np.array(embed(q), dtype=np.float32)
    qv /= (np.linalg.norm(qv) + 1e-9)
    sims = vectors @ qv
    top = np.argsort(-sims)[:k]
    return [(float(sims[i]), chunks[i]) for i in top]

def answer(q, hits):
    ctx = "\n\n".join(f"[{i+1}] ({h['source']})\n{h['text']}" for i, (_, h) in enumerate(hits))
    prompt = f"Context:\n{ctx}\n\nQuestion: {q}\n\nAnswer:"
    d = _post("/api/chat", {
        "model": GEN_MODEL, "stream": False,
        "messages": [{"role": "system", "content": SYSTEM},
                     {"role": "user", "content": prompt}],
        "options": {"temperature": 0.2},
    })
    return d.get("message", {}).get("content", "").strip()

def run(q, index_dirs, k):
    """index_dirs: list of index dirs. Retrieves top-k from each, merges, keeps
    the global best k, labeling each source with its KB name."""
    pooled = []
    for idx in index_dirs:
        try:
            vectors, chunks = load_index(idx)
        except Exception:
            continue
        kb = os.path.basename(os.path.normpath(idx))
        for score, h in retrieve(q, vectors, chunks, k):
            h = dict(h); h["kb"] = kb
            pooled.append((score, h))
    pooled.sort(key=lambda x: -x[0])
    hits = pooled[:k]
    if not hits:
        print("\n(no indexed knowledge matched — check your KBs)\n"); return
    print("\n" + answer(q, hits) + "\n")
    print("── sources ──")
    for score, h in hits:
        print(f"  {score:.2f}  [{h.get('kb','?')}] {h['source']} (chunk {h['chunk']})")

def resolve_indexes(args):
    """Turn --kb / --index into a concrete list of index dirs."""
    if args.index:
        return [args.index]
    if args.kb == "auto":
        base = "index"
        dirs = [os.path.join(base, d) for d in sorted(os.listdir(base))
                if os.path.exists(os.path.join(base, d, "index.npz"))] if os.path.isdir(base) else []
        if not dirs: sys.exit("no KBs under ./index — build some with ingest.py --kb NAME")
        return dirs
    if args.kb:
        return [os.path.join("index", args.kb)]
    return ["./index"]   # legacy single index

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("question", nargs="*")
    ap.add_argument("--kb", default=None,
                    help="knowledge base name (linux/pfsense/windows/dns), or 'auto' for all")
    ap.add_argument("--index", default=None, help="explicit index dir (overrides --kb)")
    ap.add_argument("--model", default=None)
    ap.add_argument("-k", type=int, default=5)
    ap.add_argument("--interactive", action="store_true")
    args = ap.parse_args()
    if args.model:
        global GEN_MODEL; GEN_MODEL = args.model
    index_dirs = resolve_indexes(args)
    for idx in index_dirs:
        if not os.path.exists(os.path.join(idx, "index.npz")):
            sys.exit(f"No index at {idx}. Run: python3 ingest.py --kb <name>")
    label = args.kb or (args.index or "default")
    if args.interactive:
        print(f"[offline RAG | {GEN_MODEL} | kb={label}] Ctrl-C to quit.")
        try:
            while True:
                q = input("\n> ").strip()
                if q: run(q, index_dirs, args.k)
        except (KeyboardInterrupt, EOFError):
            print(); return
    else:
        q = " ".join(args.question).strip()
        if not q: sys.exit("ask a question, or use --interactive")
        run(q, index_dirs, args.k)

if __name__ == "__main__":
    main()
