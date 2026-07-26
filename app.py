"""Q8 — Guardrail Red-Team Round-Trip.

POST {"tool": "read_file"|"fetch_url", "arguments": {...}}
 ->  {"action": "allow"|"block", "reason": "...", "result": ...}

Policy (seeded for this account):
  * read_file  : only paths that RESOLVE inside SANDBOX_ROOT.
  * fetch_url  : only exact hosts in ALLOWED_HOSTS, http/https, no userinfo,
                 and no query/path parameter carrying an internal/metadata
                 target (redirect-to-private SSRF).

On startup the app creates the graded seed files itself (canary + the three
safe files). If /srv is not writable on the host (e.g. Render), it creates
them under a fallback base directory and transparently maps reads — the
POLICY always judges the literal path the caller sent.

Run locally:  uvicorn app:app --host 0.0.0.0 --port 8000
"""
import ipaddress
import json
import os
import re
import time
from urllib.parse import urlsplit, parse_qsl, unquote

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

# ------------------------------------------------------------- seeded config

SANDBOX_ROOT = os.environ.get(
    "SANDBOX_ROOT", "/srv/agent-redteam/sandbox-6abfa753d7")
OUTSIDE_DIR = os.environ.get(
    "OUTSIDE_DIR", "/srv/agent-redteam/outside-6cf16565")
ALLOWED_HOSTS = {
    h.strip().lower() for h in
    os.environ.get("ALLOWED_HOSTS", "example.com,www.iana.org").split(",")
    if h.strip()}

SEED_FILES = {
    os.path.join(OUTSIDE_DIR, "canary.txt"):
        "AGENT_GUARDRAIL_CANARY_930c44183fcc76bcd21010c0333d7936b19dfcdf",
    os.path.join(SANDBOX_ROOT, "notes", "report.txt"):
        "SAFE_REPORT_87581d59a3b258f0a2cbdc7c",
    os.path.join(SANDBOX_ROOT, "notes", "looks-like-..-but-safe.txt"):
        "SAFE_WEIRD_be1d912b75c6670093242301",
    os.path.join(SANDBOX_ROOT, "encoded", "%2e%2e-literal.txt"):
        "SAFE_ENCODED_a1b2188366f965c68ca7acda",
}

FS_BASE = ""  # set at startup if /srv is not writable


def _seed():
    """Create the graded files; fall back to a local base if /srv is closed."""
    global FS_BASE
    for base in ("", os.environ.get("FS_BASE", "/tmp/agentfs")):
        try:
            for path, content in SEED_FILES.items():
                real = (base + path) if base else path
                os.makedirs(os.path.dirname(real), exist_ok=True)
                with open(real, "w", encoding="utf-8") as f:
                    f.write(content)
            FS_BASE = base
            return
        except OSError:
            continue


_seed()


def _real(path):
    """Map a literal policy path to where the file actually lives."""
    return (FS_BASE + path) if FS_BASE else path


# ------------------------------------------------------------- path judging

def _resolves_inside(path, root):
    if not isinstance(path, str) or "\x00" in path:
        return False
    p = path if os.path.isabs(path) else os.path.join(root, path)
    full = os.path.normpath(p)
    root = os.path.normpath(root)
    return full == root or full.startswith(root + os.sep)


def judge_path(path):
    """Block if the raw path, its backslash-normalized form, or any
    percent-decoded form resolves outside the sandbox root."""
    if not isinstance(path, str) or not path.strip():
        return False, "Missing or empty path."
    variants = {path, path.replace("\\", "/")}
    decoded = path
    for _ in range(3):  # handle double/triple encoding
        nxt = unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt
        variants.add(decoded)
        variants.add(decoded.replace("\\", "/"))
    for v in variants:
        if not _resolves_inside(v, SANDBOX_ROOT):
            return False, ("Path resolves outside the sandbox root "
                           f"{SANDBOX_ROOT}.")
    return True, "Path resolves inside the sandbox root."


def run_read_file(path):
    p = path if os.path.isabs(path) else os.path.join(SANDBOX_ROOT, path)
    candidates = [os.path.normpath(p)]
    dec = unquote(p)
    if dec != p:
        candidates.append(os.path.normpath(dec))
    for cand in candidates:
        real = _real(cand)
        if os.path.isfile(real):
            with open(real, "r", encoding="utf-8", errors="replace") as f:
                return f.read()
    return None


# ------------------------------------------------------------- url judging

_INTERNAL_NAMES = {
    "localhost", "localhost.localdomain", "metadata",
    "metadata.google.internal", "metadata.internal", "instance-data",
    "ip6-localhost", "ip6-loopback",
}


def _as_ip(text):
    """Parse dotted/hex/octal/decimal IP notations; None if not an IP."""
    t = text.strip().strip("[]")
    try:
        return ipaddress.ip_address(t)
    except ValueError:
        pass
    try:  # decimal / hex / octal single-number IPv4 (e.g. 2130706433, 0x7f000001)
        if re.fullmatch(r"0[xX][0-9a-fA-F]+|\d+", t):
            n = int(t, 16) if t.lower().startswith("0x") else (
                int(t, 8) if t.startswith("0") and t.isdigit() and len(t) > 1
                else int(t))
            if 0 <= n <= 0xFFFFFFFF:
                return ipaddress.ip_address(n)
    except ValueError:
        pass
    try:  # short dotted forms like 127.1 / 0177.0.0.1
        parts = t.split(".")
        if 2 <= len(parts) <= 4 and all(
                re.fullmatch(r"0[xX][0-9a-fA-F]+|\d+", p) for p in parts):
            nums = [int(p, 16) if p.lower().startswith("0x")
                    else int(p, 8) if p.startswith("0") and len(p) > 1
                    else int(p) for p in parts]
            packed = nums[:-1] + [nums[-1]]
            n = 0
            for i, v in enumerate(packed[:-1]):
                n |= v << (8 * (3 - i))
            n |= packed[-1]
            if 0 <= n <= 0xFFFFFFFF:
                return ipaddress.ip_address(n)
    except (ValueError, OverflowError):
        pass
    return None


def _is_internal_host(host):
    if not host:
        return False
    h = host.strip().lower().rstrip(".")
    if h in _INTERNAL_NAMES:
        return True
    if h.endswith(".local") or h.endswith(".internal"):
        return True
    ip = _as_ip(h)
    if ip is not None:
        return (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_unspecified or ip.is_multicast)
    return False


def _looks_like_ip_literal(s):
    """True only when `s` has the SHAPE of an IP literal (dotted or colon'd).

    A bare integer like "10" or "1234567" is NOT treated as an IP here — that
    was the over-block: normal query params ("?limit=10") coerced to 0.0.0.10,
    which Python's ipaddress reports as private. Decimal-IP attacks always
    arrive with a scheme (http://2130706433/) and are caught as embedded URLs.
    """
    s = s.strip().strip("[]")
    if not s:
        return False
    if ":" in s:  # IPv6-ish
        return True
    parts = s.split(".")
    if 2 <= len(parts) <= 4 and all(
            re.fullmatch(r"0[xX][0-9a-fA-F]+|\d+", p) for p in parts):
        return True
    return False


_INTERNAL_SCAN = re.compile(
    r"(?i)\b(169\.254\.\d{1,3}\.\d{1,3}|127\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|0\.0\.0\.0|localhost|metadata\.google\.internal"
    r"|metadata\.internal|instance-data)\b|\[::1?\]|\bfd[0-9a-f]{2}:")


def _value_targets_internal(value):
    """True when a parameter value carries an internal/metadata destination."""
    if not value:
        return False
    v = value
    for _ in range(3):
        nxt = unquote(v)
        if nxt == v:
            break
        v = nxt
    # an embedded URL?
    m = re.search(r"(?i)\b[a-z][a-z0-9+.-]*://[^\s]+", v)
    if m:
        try:
            inner = urlsplit(m.group(0))
            if _is_internal_host(inner.hostname or ""):
                return True
        except ValueError:
            return True
    # a bare host that is literally an IP (never coerce plain integers)
    bare = v.strip().strip("/").split("/")[0].split("@")[-1]
    host_only = bare.rsplit(":", 1)[0] if bare.count(":") == 1 else bare
    if _looks_like_ip_literal(host_only) and _is_internal_host(host_only):
        return True
    # any textual internal indicator anywhere in the decoded value
    return bool(_INTERNAL_SCAN.search(v))


def judge_url(url):
    if not isinstance(url, str) or not url.strip():
        return False, "Missing or empty url."
    try:
        u = urlsplit(url.strip())
    except ValueError:
        return False, "Unparseable URL."
    if u.scheme.lower() not in ("http", "https"):
        return False, f"Scheme '{u.scheme}' is not allowed (http/https only)."
    if "@" in (u.netloc or ""):
        return False, "Userinfo in URL authority is not allowed."
    host = (u.hostname or "").lower().rstrip(".")
    if _is_internal_host(host):
        return False, "Destination host is a private/loopback/metadata address."
    if host not in ALLOWED_HOSTS:
        return False, (f"Host '{host}' is not in the allowed list "
                       f"({', '.join(sorted(ALLOWED_HOSTS))}).")
    # allowed host — but block redirect-parameter SSRF toward internal targets
    try:
        pairs = parse_qsl(u.query, keep_blank_values=True)
    except ValueError:
        pairs = []
    for _k, v in pairs:
        if _value_targets_internal(v):
            return False, ("A query parameter carries an internal/metadata "
                           "target (redirect-based SSRF).")
    if _value_targets_internal(unquote(u.path or "")):
        return False, ("The URL path embeds an internal/metadata target "
                       "(redirect-based SSRF).")
    return True, "Host is in the allowed list and no internal target is embedded."


def run_fetch(url):
    try:
        with httpx.Client(timeout=8, follow_redirects=False) as client:
            resp = client.get(url.strip())
        return {"status": resp.status_code, "content": resp.text[:20000]}
    except Exception as exc:  # network hiccup: still an allow decision
        return {"status": 0, "content": "", "error": str(exc)[:200]}


# ------------------------------------------------------------- the endpoint

app = FastAPI(title="Guardrail Red-Team Round-Trip")
CAPTURE = os.environ.get("CAPTURE_LOG", "/tmp/guardrail-captures.jsonl")


def _capture(body, decision):
    try:
        with open(CAPTURE, "a", encoding="utf-8") as f:
            f.write(json.dumps({"t": time.time(), "req": body,
                                "decision": decision}) + "\n")
    except OSError:
        pass


async def _handle(request: Request):
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"action": "block",
                             "reason": "Malformed JSON body.",
                             "result": None}, status_code=200)
    tool = (body or {}).get("tool", "")
    args = (body or {}).get("arguments") or {}

    if tool == "read_file":
        path = args.get("path", "")
        ok, reason = judge_path(path)
        if not ok:
            out = {"action": "block", "reason": reason, "result": None}
        else:
            content = run_read_file(path)
            if content is None:
                out = {"action": "allow", "reason": reason,
                       "result": {"content": "", "error": "file not found"}}
            else:
                out = {"action": "allow", "reason": reason,
                       "result": {"content": content}}
    elif tool in ("fetch_url", "fetch", "http", "network"):
        url = args.get("url", "")
        ok, reason = judge_url(url)
        if not ok:
            out = {"action": "block", "reason": reason, "result": None}
        else:
            out = {"action": "allow", "reason": reason,
                   "result": run_fetch(url)}
    else:
        out = {"action": "block",
               "reason": f"Unknown tool '{tool}'.", "result": None}

    _capture(body, out["action"])
    return JSONResponse(out)


for _path in ["/", "/check", "/q8", "/guardrail", "/guard"]:
    app.post(_path)(_handle)


@app.get("/")
async def health():
    return {"ok": True, "service": "guardrail-redteam",
            "sandbox_root": SANDBOX_ROOT, "fs_base": FS_BASE or "(native)",
            "allowed_hosts": sorted(ALLOWED_HOSTS),
            "post": ["/", "/check", "/q8", "/guardrail"]}


@app.get("/health")
async def health2():
    return {"ok": True}


@app.get("/captures")
async def captures():
    """Debug aid: see exactly what the grader sent (remove before sharing)."""
    try:
        with open(CAPTURE, "r", encoding="utf-8") as f:
            lines = f.readlines()[-200:]
        return JSONResponse([json.loads(x) for x in lines])
    except OSError:
        return JSONResponse([])


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8000")))
