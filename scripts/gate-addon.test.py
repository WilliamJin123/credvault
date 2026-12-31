#!/usr/bin/env python3
"""python3 scripts/gate-addon.test.py

Which requests get the real key. mitmproxy is a stub here, so this runs anywhere; each case is a request as the addon sees it.
"""
import json
import os
import sys
import types

here = os.path.dirname(os.path.realpath(__file__))
S, REAL = "wsk_" + "a" * 28, "real-key-value"

m = types.ModuleType("mitmproxy")
m.http = types.SimpleNamespace(HTTPFlow=object, Response=types.SimpleNamespace(make=lambda code, *_: code))
sys.modules["mitmproxy"] = m

r, w = os.pipe()
er, ew = os.pipe()
os.write(w, json.dumps({"ports": {"4790": "t", "4791": "other"}, "keys": {S: {"role": "t", "name": "K", "value": REAL, "hosts": ["api.exa.ai"]}}}).encode())
os.close(w)
source = open(os.path.join(here, "..", "gate", "addon.py")).read().replace("os.fdopen(3,", f"os.fdopen({r},").replace("os.fdopen(4,", f"os.fdopen({ew},")
addon = {}
exec(compile(source, "addon.py", "exec"), addon)


class Multi(dict):
    def items(self, multi=False):
        return list(super().items())

    def get_all(self, k):
        return [self[k]]

    def set_all(self, k, v):
        self[k] = v[0]


def ask(dialed, host=None, scheme="https", port=4790, key=S):
    req = types.SimpleNamespace(host=dialed, pretty_host=host or dialed, scheme=scheme, path="/x?a=1", headers=Multi({"x-api-key": key}), query=Multi(), raw_content=b"")
    flow = types.SimpleNamespace(request=req, response=None, client_conn=types.SimpleNamespace(sockname=("127.0.0.1", port)))
    addon["request"](flow)
    return flow.response or req.headers["x-api-key"]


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
bad = [f"{name}: got {got!r}, want {want!r}" for name, got, want in CASES if got != want]
print("\n".join(bad) or f"ok: {len(CASES)} requests")
sys.exit(bool(bad))
