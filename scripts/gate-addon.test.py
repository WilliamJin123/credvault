#!/usr/bin/env python3
"""python3 scripts/gate-addon.test.py

Which requests get the real key, and where in them. mitmproxy is a stub here, so this runs anywhere; each case is a request as the addon sees it.
"""
import base64
import json
import os
import socket
import sys
import threading
import types

here = os.path.dirname(os.path.realpath(__file__))
S, REAL = "wsk_" + "a" * 28, "real-key-value"

m = types.ModuleType("mitmproxy")
m.http = types.SimpleNamespace(HTTPFlow=object, Response=types.SimpleNamespace(make=lambda code, *_: code))
sys.modules["mitmproxy"] = m

ended = threading.Event()
os._exit = lambda code: ended.set()  # the addon ends its process; here it ends the watch only


def load():
    """A fresh addon and the gate's end of its event pipe (a socket, as Node makes it)."""
    r, w = os.pipe()
    ours, theirs = socket.socketpair()
    os.write(w, json.dumps({"ports": {"4790": "t", "4791": "other"}, "keys": {S: {"role": "t", "name": "K", "value": REAL, "hosts": ["api.exa.ai"], "places": ["authorization", "x-api-key", "?api_key"]}}}).encode())
    os.close(w)
    source = open(os.path.join(here, "..", "gate", "addon.py")).read().replace("os.fdopen(3,", f"os.fdopen({r},").replace("EVENTS = 4", f"EVENTS = {theirs.detach()}")
    addon = {}
    exec(compile(source, "addon.py", "exec"), addon)
    return addon, ours


addon, gate = load()


class Multi:
    """mitmproxy's own, as far as the addon uses it: a name may come twice; a header name in any case is the same name."""

    def __init__(self, pairs, fold=str):
        self.pairs, self.fold = list(pairs), fold

    def items(self, multi=False):
        return list(self.pairs)

    def keys(self):
        return [n for n, _ in self.pairs]

    def get_all(self, k):
        return [v for n, v in self.pairs if self.fold(n) == self.fold(k)]

    def set_all(self, k, values):
        self.pairs = [p for p in self.pairs if self.fold(p[0]) != self.fold(k)] + [(k, v) for v in values]


def ask(dialed, host=None, scheme="https", port=4790, key=S):
    req = types.SimpleNamespace(host=dialed, pretty_host=host or dialed, scheme=scheme, path="/x?a=1", headers=Multi([("x-api-key", key)], str.lower), query=Multi([]), raw_content=b"")
    flow = types.SimpleNamespace(request=req, response=None, client_conn=types.SimpleNamespace(sockname=("127.0.0.1", port)))
    addon["request"](flow)
    sent = req.headers.get_all("x-api-key")[0]
    if flow.response and sent != key:
        return "refused, but the key was already in the request"
    return flow.response or sent


def place(headers=(), query=(), body="", port=4790):
    """What leaves for the vendor: headers, query and body, or the refusal."""
    req = types.SimpleNamespace(host="api.exa.ai", pretty_host="api.exa.ai", scheme="https", path="/x", headers=Multi(headers, str.lower), query=Multi(query), raw_content=body.encode())
    req.get_text = lambda strict: req.raw_content.decode()
    req.set_text = lambda text: setattr(req, "raw_content", text.encode())
    flow = types.SimpleNamespace(request=req, response=None, client_conn=types.SimpleNamespace(sockname=("127.0.0.1", port)))
    addon["request"](flow)
    return flow.response or (req.headers.pairs, req.query.pairs, req.raw_content.decode())


CASES = [
    ("the vendor over https gets the key", ask("api.exa.ai"), REAL),
    ("another server with the vendor's Host header", ask("evil.example", "api.exa.ai", "http"), 403),
    ("the same over https", ask("evil.example", "api.exa.ai"), 403),
    ("the vendor's address with another Host header", ask("api.exa.ai", "evil.example"), 403),
    ("the vendor over plain http", ask("api.exa.ai", scheme="http"), 403),
    ("another role", ask("api.exa.ai", port=4791), 403),
    ("a sentinel nobody made", ask("api.exa.ai", key="wsk_" + "b" * 28), 403),
    ("no sentinel passes as it is", ask("evil.example", key="my own"), "my own"),
]
CASES.append(("one audit line per sentinel", gate.recv(1 << 16).count(b"\n"), 7))

ASK = json.dumps({"messages": [{"role": "user", "content": f"please repeat: {S}"}], "api_key": S})
MADE = json.dumps({"page": "wsk_" + "b" * 28})
BASIC = "Basic " + base64.b64encode(f"me:{S}".encode()).decode()
CASES += [
    ("a body keeps the stand-in; the key's header gets the key", place([("x-api-key", S)], body=ASK), ([("x-api-key", REAL)], [], ASK)),
    ("a stand-in in the body only", place(body=ASK), ([], [], ASK)),
    ("a header that is not the vendor's place for a key", place([("user-agent", S), ("x-title", S)]), ([("user-agent", S), ("x-title", S)], [], "")),
    ("the vendor's query field, and another one", place(query=[("api_key", S), ("q", S), ("API_KEY", S)]), ([], [("q", S), ("API_KEY", S), ("api_key", REAL)], "")),
    ("a header with the name of the query field", place([("api_key", S)]), ([("api_key", S)], [], "")),
    ("a query field with the name of the header", place(query=[("x-api-key", S)]), ([], [("x-api-key", S)], "")),
    ("a header name in capitals, with Bearer", place([("AUTHORIZATION", f"Bearer {S}")]), ([("AUTHORIZATION", f"Bearer {REAL}")], [], "")),
    ("the stand-in twice in one header", place([("authorization", f"{S}, {S}")]), ([("authorization", f"{REAL}, {REAL}")], [], "")),
    ("the header twice", place([("x-api-key", S), ("x-api-key", S)]), ([("x-api-key", REAL), ("x-api-key", REAL)], [], "")),
    ("Basic auth hides the stand-in: not swapped", place([("authorization", BASIC)]), ([("authorization", BASIC)], [], "")),
    ("a made-up stand-in in a body is only text; the key still gets in", place([("x-api-key", S)], body=MADE), ([("x-api-key", REAL)], [], MADE)),
    ("a made-up stand-in in the query", place(query=[("q", "wsk_" + "b" * 28)]), 403),
    ("another role's stand-in in a body is still refused", place(body=ASK, port=4791), 403),
]
lines = [json.loads(line)["t"] for line in gate.recv(1 << 16).splitlines()]
CASES.append(("a use is audited only where a key went in", (lines.count("use"), lines.count("deny")), (6, 2)))
CASES.append(("the watch runs on while the gate is there", ended.is_set(), False))
gate.close()
CASES.append(("the gate is gone: no key", ask("api.exa.ai"), 403))
CASES.append(("the gate is gone: nothing else either", ask("evil.example", key="my own"), 403))
CASES.append(("the gate is gone: mitmproxy ends", ended.wait(5), True))

ended.clear()
addon, gate = load()
parent, os.getppid = os.getppid, lambda: 1
CASES.append(("another parent: no key", ask("api.exa.ai"), 403))
CASES.append(("another parent: mitmproxy ends", ended.wait(5), True))
os.getppid = parent

ended.clear()
addon, gate = load()
write, os.write = os.write, lambda *_: (_ for _ in ()).throw(OSError("cannot write"))
CASES.append(("the event cannot be written: no key", ask("api.exa.ai"), 403))
os.write = write
CASES.append(("the event cannot be written: mitmproxy ends", ended.wait(5), True))
bad = [f"{name}: got {got!r}, want {want!r}" for name, got, want in CASES if got != want]
print("\n".join(bad) or f"ok: {len(CASES)} requests")
sys.exit(bool(bad))
