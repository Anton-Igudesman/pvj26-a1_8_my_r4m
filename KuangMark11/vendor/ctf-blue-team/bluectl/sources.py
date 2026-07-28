"""
bluectl.sources - where events come from. ADAPT the fetch_* functions to your
CTF's real interfaces (JSON API / RSS / IMAP / shared file). Parsing of ticket
text is defensive: we extract IP/user with strict patterns and validate them
before anything touches SSH.
"""
from __future__ import annotations
import json, os, re, urllib.request
from . import core

# ---- fetchers (ADAPT THESE) ------------------------------------------------
def fetch_json_or_file(source: str) -> list:
    """Return a list of dicts. Works for an HTTP JSON endpoint or a file of
    one-JSON-object-per-line. Replace with IMAP/RSS if that's what you have."""
    if source.startswith("http"):
        with urllib.request.urlopen(source, timeout=10) as r:
            data = json.loads(r.read())
        if isinstance(data, dict):
            data = data.get("tickets") or data.get("results") or data.get("items") or []
        return list(data)
    if os.path.isfile(source):
        out = []
        for line in open(source):
            line = line.strip()
            if not line: continue
            try: out.append(json.loads(line))
            except Exception: out.append({"id": line, "title": line, "body": line})
        return out
    return []

# ---- new-box detection + safe parsing --------------------------------------
RELEASE_HINTS = ("released", "new box", "new machine", "asset", "provisioned",
                 "handed off", "your network", "server available", "credentials")

def is_new_box(t: dict) -> bool:
    blob = f"{t.get('title','')} {t.get('body','')}".lower()
    return any(h in blob for h in RELEASE_HINTS) and core.find_ip(blob) is not None

_USERPASS_RE = re.compile(
    r"(?:user(?:name)?|login)\s*[:=]\s*(?P<u>[A-Za-z0-9._-]+).*?"
    r"(?:pass(?:word)?|pwd)\s*[:=]\s*(?P<p>\S+)",
    re.IGNORECASE | re.DOTALL)

def parse_new_box(t: dict, llm=None) -> dict | None:
    """Extract {host, user, password} from a ticket. Regex first; optional LLM
    fallback for messy text. Returns None if we can't get a valid host."""
    blob = f"{t.get('title','')}\n{t.get('body','')}"
    host = core.find_ip(blob)
    user = pw = None
    m = _USERPASS_RE.search(blob)
    if m:
        user = core.sanitize_user(m.group("u")); pw = m.group("p")
    # LLM fallback ONLY to extract structured data — never to decide actions.
    if (not host or not user) and llm is not None:
        got = llm.extract_json(
            "Extract host/user/password from this CTF ticket as JSON with keys "
            "host,user,password (null if absent). Ticket:\n" + blob)
        if isinstance(got, dict):
            host = host or (got.get("host") if core.valid_host(str(got.get("host",""))) else None)
            user = user or core.sanitize_user(got.get("user"))
            pw = pw or got.get("password")
    if not host or not core.valid_host(host):
        return None
    return {"id": str(t.get("id", host)), "host": host, "user": user or "root",
            "password": pw, "title": t.get("title", "")}

# ---- scanner findings ------------------------------------------------------
def parse_findings(items: list) -> list:
    """Normalize scanner output to {id,severity,title,detail,url}. Adapt to your
    scanner's schema (ZAP, Nikto, Nuclei, custom)."""
    out = []
    for it in items:
        out.append({
            "id": str(it.get("id") or it.get("alert") or it.get("name") or hash(str(it))),
            "severity": str(it.get("severity") or it.get("risk") or "info"),
            "title": it.get("title") or it.get("alert") or it.get("name") or "finding",
            "detail": it.get("detail") or it.get("description") or "",
            "url": it.get("url") or it.get("uri") or "",
        })
    return out
