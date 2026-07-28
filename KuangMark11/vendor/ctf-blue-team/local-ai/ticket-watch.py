#!/usr/bin/env python3
"""
ticket-watch.py - SKELETON. Poll your team's ticketing/announcement source and
alert (and optionally summarize via the local model) when a new box is released.

You MUST adapt fetch_tickets() to whatever the CTF actually exposes. Common cases
are stubbed below: an HTTP/JSON API, an RSS/Atom feed, an IMAP mailbox, or a
shared file that staff append to. Pick one, delete the rest.

It deliberately does NOT auto-run destructive actions by default. Wire the
optional hook to your first-contact.sh only once you trust the parsing.

  python3 ticket-watch.py --source http://scorebot.local/api/tickets --interval 20
"""
import sys, os, json, time, argparse, hashlib, subprocess, urllib.request

SEEN = set()

# ---- ADAPT THIS to your CTF's interface ------------------------------------
def fetch_tickets(source: str) -> list:
    """Return a list of dicts like {'id','title','body'}. Stub examples: """
    # (A) HTTP JSON API:
    if source.startswith("http"):
        with urllib.request.urlopen(source, timeout=10) as r:
            data = json.loads(r.read())
        # adjust to the real schema:
        return [{"id": str(t.get("id")), "title": t.get("title", ""),
                 "body": t.get("body", "")} for t in data.get("tickets", data if isinstance(data, list) else [])]
    # (B) A shared file staff append to (one JSON object per line):
    if os.path.isfile(source):
        out = []
        for line in open(source):
            line = line.strip()
            if line:
                try: out.append(json.loads(line))
                except Exception: out.append({"id": hashlib.md5(line.encode()).hexdigest(), "title": line, "body": ""})
        return out
    # (C) IMAP / RSS: implement with imaplib / feedparser as needed.
    raise SystemExit(f"Adapt fetch_tickets() for source: {source}")

# ---- box-release detection --------------------------------------------------
RELEASE_HINTS = ("released", "new box", "asset", "provisioned", "handed off",
                 "your network", "server available", "ip:")

def looks_like_release(t: dict) -> bool:
    blob = (t.get("title", "") + " " + t.get("body", "")).lower()
    return any(h in blob for h in RELEASE_HINTS)

def summarize_local(text: str) -> str:
    """Optional: one-line triage via the local model (best-effort)."""
    try:
        import ask  # reuse the RAG client
        return ask.answer("Summarize this CTF ticket in one line and list any IPs/hostnames:",
                          [(1.0, {"source": "ticket", "text": text, "chunk": 0})])
    except Exception:
        return ""

def notify(t: dict, summary: str):
    print("\a")  # terminal bell
    print("=" * 60)
    print(f"NEW TICKET  #{t.get('id')}  {t.get('title','')}")
    if t.get("body"): print(t["body"][:500])
    if summary: print(f"\n[local-model] {summary}")
    print("=" * 60, flush=True)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", required=True, help="URL / file / mailbox")
    ap.add_argument("--interval", type=int, default=20)
    ap.add_argument("--summarize", action="store_true", help="use local model to summarize")
    ap.add_argument("--on-release", default="", help="command to run on a release ticket "
                    "(e.g. 'notify-send'); the ticket body is passed on stdin. NOT first-contact by default.")
    args = ap.parse_args()
    print(f"[*] watching {args.source} every {args.interval}s (Ctrl-C to stop)")
    while True:
        try:
            for t in fetch_tickets(args.source):
                tid = str(t.get("id"))
                if tid in SEEN:
                    continue
                SEEN.add(tid)
                if looks_like_release(t):
                    s = summarize_local(t.get("body", t.get("title", ""))) if args.summarize else ""
                    notify(t, s)
                    if args.on_release:
                        try:
                            subprocess.run(args.on_release, shell=True,
                                           input=(t.get("body", "") or "").encode(), timeout=30)
                        except Exception as e:
                            print(f"  on-release hook failed: {e}")
        except KeyboardInterrupt:
            print("\nbye"); return
        except Exception as e:
            print(f"  fetch error: {e}")
        time.sleep(args.interval)

if __name__ == "__main__":
    main()
