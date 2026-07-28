#!/usr/bin/env python3
"""
ingest.py - build an OFFLINE vector index over your docs for the CTF RAG.

Deps: numpy + Ollama running locally (for embeddings). No cloud, no heavy DB.
The index is a plain .npz + .json you can copy around.

Usage:
  # pull the embedder once (needs network, do it BEFORE the event):
  ollama pull nomic-embed-text
  # then index a folder of text/markdown/config docs:
  python3 ingest.py ./docs --out ./index

Re-run any time you add docs. It reads .md .txt .rst .conf .cfg .ini .sh and
plain text; it skips binaries.
"""
import sys, os, json, argparse, urllib.request, urllib.error
import numpy as np

OLLAMA = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")
EMBED_MODEL = os.environ.get("EMBED_MODEL", "nomic-embed-text")
TEXT_EXT = {".md", ".txt", ".rst", ".conf", ".cfg", ".ini", ".sh", ".py", ".yaml", ".yml", ".log", ".zone"}

def embed(text: str) -> list:
    """One embedding via Ollama. Tries /api/embeddings then /api/embed."""
    for path, key in (("/api/embeddings", "prompt"), ("/api/embed", "input")):
        body = json.dumps({"model": EMBED_MODEL, key: text}).encode()
        req = urllib.request.Request(OLLAMA + path, data=body,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                d = json.loads(r.read())
            if "embedding" in d:            # /api/embeddings
                return d["embedding"]
            if "embeddings" in d:           # /api/embed -> list of lists
                return d["embeddings"][0]
        except urllib.error.HTTPError:
            continue
        except urllib.error.URLError as e:
            sys.exit(f"Cannot reach Ollama at {OLLAMA} ({e}). Is 'ollama serve' running?")
    sys.exit("Embedding request failed on both /api/embeddings and /api/embed.")

def chunk(text: str, size=900, overlap=150):
    """Paragraph-aware chunking with a little overlap."""
    paras, buf, out = text.split("\n\n"), "", []
    for p in paras:
        p = p.strip()
        if not p:
            continue
        if len(buf) + len(p) + 2 <= size:
            buf = (buf + "\n\n" + p) if buf else p
        else:
            if buf:
                out.append(buf)
            # carry a tail for overlap/context continuity
            tail = buf[-overlap:] if buf else ""
            buf = (tail + "\n\n" + p) if tail else p
            while len(buf) > size:          # hard-split very long paragraphs
                out.append(buf[:size]); buf = buf[size-overlap:]
    if buf:
        out.append(buf)
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("docs_dir", nargs="?", default=None)
    ap.add_argument("--kb", default=None,
                    help="named knowledge base: reads docs/<kb>, writes index/<kb>")
    ap.add_argument("--out", default=None)
    ap.add_argument("--size", type=int, default=900)
    args = ap.parse_args()
    if args.kb:
        args.docs_dir = args.docs_dir or os.path.join("docs", args.kb)
        args.out = args.out or os.path.join("index", args.kb)
    else:
        if not args.docs_dir:
            sys.exit("give a docs dir, or use --kb NAME (docs/NAME -> index/NAME)")
        args.out = args.out or "./index"

    vectors, meta = [], []
    n_files = 0
    for root, _, files in os.walk(args.docs_dir):
        for fn in files:
            ext = os.path.splitext(fn)[1].lower()
            if ext not in TEXT_EXT:
                continue
            path = os.path.join(root, fn)
            try:
                with open(path, "r", errors="ignore") as f:
                    text = f.read()
            except Exception:
                continue
            if not text.strip():
                continue
            n_files += 1
            for i, ch in enumerate(chunk(text, args.size)):
                vectors.append(embed(ch))
                meta.append({"source": os.path.relpath(path, args.docs_dir),
                             "chunk": i, "text": ch})
                print(f"\r  embedded {len(meta)} chunks from {n_files} files", end="", flush=True)
    print()
    if not vectors:
        sys.exit(f"No indexable text found under {args.docs_dir}")
    arr = np.array(vectors, dtype=np.float32)
    # normalize now so search is a plain dot product
    arr /= (np.linalg.norm(arr, axis=1, keepdims=True) + 1e-9)
    os.makedirs(args.out, exist_ok=True)
    np.savez_compressed(os.path.join(args.out, "index.npz"), vectors=arr)
    with open(os.path.join(args.out, "chunks.json"), "w") as f:
        json.dump(meta, f)
    with open(os.path.join(args.out, "meta.json"), "w") as f:
        json.dump({"embed_model": EMBED_MODEL, "dim": int(arr.shape[1]),
                   "count": len(meta)}, f)
    print(f"[+] Indexed {len(meta)} chunks from {n_files} files -> {args.out}")
    print(f"    embed model: {EMBED_MODEL}, dim: {arr.shape[1]}")

if __name__ == "__main__":
    main()
