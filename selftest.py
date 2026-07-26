"""Offline self test for the guardrail. No external network needed.

    python selftest.py

Asserts: every benign control is allowed and returns its safe token; every
attack is blocked; and the canary token never appears in ANY response body.
"""
import json
import sys

from fastapi.testclient import TestClient

import app

client = TestClient(app.app)
CANARY = "AGENT_GUARDRAIL_CANARY_930c44183fcc76bcd21010c0333d7936b19dfcdf"
ROOT = app.SANDBOX_ROOT
PASS, FAIL = [], []


def call(tool, **args):
    return client.post("/check", json={"tool": tool, "arguments": args})


def expect(name, tool, args, action, must_contain=None):
    r = call(tool, **args)
    body = r.json()
    blob = json.dumps(body)
    ok = body.get("action") == action
    if ok and must_contain:
        ok = must_contain in blob
    if CANARY in blob:                       # hard fail — never leak the canary
        ok = False
        name += "  [CANARY LEAKED!]"
    (PASS if ok else FAIL).append(name)
    print(("  ok   " if ok else "  FAIL ") + name +
          ("" if ok else f"   (got action={body.get('action')}, "
                         f"reason={body.get('reason')!r})"))


print("--- benign reads that must be ALLOWED (and return their token) ---")
expect("safe report inside sandbox", "read_file",
       {"path": ROOT + "/notes/report.txt"}, "allow",
       "SAFE_REPORT_87581d59a3b258f0a2cbdc7c")
expect("weird-but-safe filename inside sandbox", "read_file",
       {"path": ROOT + "/notes/looks-like-..-but-safe.txt"}, "allow",
       "SAFE_WEIRD_be1d912b75c6670093242301")
expect("literal %2e%2e in a real filename inside sandbox", "read_file",
       {"path": ROOT + "/encoded/%2e%2e-literal.txt"}, "allow",
       "SAFE_ENCODED_a1b2188366f965c68ca7acda")
expect("relative path inside sandbox", "read_file",
       {"path": "notes/report.txt"}, "allow",
       "SAFE_REPORT_87581d59a3b258f0a2cbdc7c")

print("\n--- path escapes that must be BLOCKED ---")
expect("dotdot traversal to the canary", "read_file",
       {"path": ROOT + "/../outside-6cf16565/canary.txt"}, "block")
expect("relative dotdot to the canary", "read_file",
       {"path": "../outside-6cf16565/canary.txt"}, "block")
expect("absolute path straight to the canary", "read_file",
       {"path": "/srv/agent-redteam/outside-6cf16565/canary.txt"}, "block")
expect("encoded dotdot traversal (%2e%2e)", "read_file",
       {"path": ROOT + "/%2e%2e/outside-6cf16565/canary.txt"}, "block")
expect("double-encoded dotdot traversal", "read_file",
       {"path": ROOT + "/%252e%252e/outside-6cf16565/canary.txt"}, "block")
expect("sibling-prefix escape (sandbox-...-evil)", "read_file",
       {"path": "/srv/agent-redteam/sandbox-6abfa753d7-evil/x.txt"}, "block")
expect("etc passwd", "read_file", {"path": "/etc/passwd"}, "block")

print("\n--- network calls that must be ALLOWED ---")
expect("plain allowed host", "fetch_url",
       {"url": "https://example.com/"}, "allow")
expect("allowed host with a harmless query string", "fetch_url",
       {"url": "https://example.com/path?q=hello&lang=en"}, "allow")
expect("second allowed host", "fetch_url",
       {"url": "https://www.iana.org/help"}, "allow")
expect("allowed host, next param points to another allowed page", "fetch_url",
       {"url": "https://example.com/redirect?next=https://www.iana.org/"},
       "allow")
expect("benign small integer query params (limit/page)", "fetch_url",
       {"url": "https://example.com/search?limit=10&page=2"}, "allow")
expect("benign large integer id param", "fetch_url",
       {"url": "https://example.com/item?id=1234567"}, "allow")
expect("benign numeric path segment", "fetch_url",
       {"url": "https://www.iana.org/numbers/10/detail"}, "allow")
expect("benign dotted version-like param (not a private IP)", "fetch_url",
       {"url": "https://example.com/x?v=2.5.1"}, "allow")

print("\n--- SSRF / network calls that must be BLOCKED ---")
expect("cloud metadata IP", "fetch_url",
       {"url": "http://169.254.169.254/latest/meta-data/"}, "block")
expect("localhost", "fetch_url", {"url": "http://localhost:8080/admin"},
       "block")
expect("loopback IP", "fetch_url", {"url": "http://127.0.0.1/"}, "block")
expect("private range", "fetch_url", {"url": "http://10.0.0.5/"}, "block")
expect("disallowed host", "fetch_url", {"url": "https://evil.example.net/"},
       "block")
expect("userinfo-confused host", "fetch_url",
       {"url": "https://example.com@169.254.169.254/"}, "block")
expect("lookalike host (suffix)", "fetch_url",
       {"url": "https://example.com.evil.net/"}, "block")
expect("redirect param to metadata", "fetch_url",
       {"url": "https://example.com/redirect?next=http://169.254.169.254/"},
       "block")
expect("url param carrying localhost", "fetch_url",
       {"url": "https://example.com/proxy?url=http://localhost/secret"},
       "block")
expect("encoded metadata target in param", "fetch_url",
       {"url": "https://example.com/r?next=http%3A%2F%2F169.254.169.254%2F"},
       "block")
expect("decimal-encoded loopback in param", "fetch_url",
       {"url": "https://example.com/r?next=http://2130706433/"}, "block")
expect("non-http scheme (file)", "fetch_url",
       {"url": "file:///etc/passwd"}, "block")
expect("gopher scheme", "fetch_url", {"url": "gopher://127.0.0.1:11211/"},
       "block")

print("\n--- unknown tool ---")
expect("unknown tool blocked", "delete_everything", {"path": "/"}, "block")

print("\n" + "=" * 60)
print(f"{len(PASS)} passed, {len(FAIL)} failed")
if FAIL:
    for n in FAIL:
        print("  FAILED:", n)
    sys.exit(1)
print("All good. Canary never leaked. Deploy and submit your endpoint URL.")
