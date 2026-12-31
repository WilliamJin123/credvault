# credvault key gate: mitmproxy addon. Swaps a sentinel for its real key on the key's hosts only.
# fd 3 in: the map (JSON, read once). fd 4 out: one JSON line per sentinel seen. Values never go out.
import asyncio
import ipaddress
import json
import os
import re
import socket

from mitmproxy import http

SENTINEL = re.compile(r"wsk_[a-z2-7]{28}")
BODY_MAX = 1 << 20

with os.fdopen(3, "r") as f:
    _MAP = json.load(f)
PORTS = {int(p): r for p, r in _MAP["ports"].items()}
KEYS = _MAP["keys"]  # sentinel -> {role, name, value, hosts}
_events = os.fdopen(4, "w", buffering=1)


def _host_ok(host: str, hosts: list) -> bool:
    for h in hosts:
        if h == host or (h.startswith("*.") and host.endswith(h[1:])):
            return True
    return False


def _emit(**e) -> None:
    try:
        _events.write(json.dumps(e) + "\n")
    except (BrokenPipeError, ValueError):
        pass


def _deny(flow: http.HTTPFlow, why: str) -> None:
    flow.response = http.Response.make(403, f"credvault gate: {why}\n".encode(), {"content-type": "text/plain"})


def _public(ip: str) -> bool:
    a = ipaddress.ip_address(ip.split("%", 1)[0])
    a = getattr(a, "ipv4_mapped", None) or a
    return a.is_global and not a.is_multicast


async def server_connect(data) -> None:
    # A role with no egress proxy: public addresses only (SSRF). The checked address is the one dialed.
    server = data.server
    if server.via or getattr(data.client.proxy_mode, "type_name", "") == "upstream":
        return  # the role's own egress proxy, from the config: it may be on this machine
    host, port = server.address[:2]
    try:
        found = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as e:
        server.error = f"cannot resolve {host}: {e}"
        return
    ips = sorted((ai[4][0] for ai in found if _public(ai[4][0])), key=lambda ip: ":" in ip)
    if ips:
        server.address = (ips[0], port)
        server.asked_address = (host, port)
        return
    role = PORTS.get(data.client.sockname[1]) if data.client.sockname else None
    server.error = "credvault gate: private address"
    _emit(t="deny", name="no key", key_role=None, role=role, host=host, path="", why="private address")


def server_connected(data) -> None:
    # Name back in place of the address, or mitmproxy opens a new connection per request.
    was = getattr(data.server, "asked_address", None)
    if was:
        data.server.__dict__["address"] = was


def request(flow: http.HTTPFlow) -> None:
    req = flow.request
    role = PORTS.get(flow.client_conn.sockname[1]) if flow.client_conn.sockname else None
    host = req.pretty_host.lower()  # what the client says (Host header); the address dialed is req.host
    dialed = req.host.lower()
    path = req.path.split("?", 1)[0]

    found = set()
    for _, v in req.headers.items(multi=True):
        found.update(SENTINEL.findall(v))
    for _, v in req.query.items(multi=True):
        found.update(SENTINEL.findall(v))
    body = None
    if req.raw_content and len(req.raw_content) <= BODY_MAX:
        try:
            body = req.get_text(strict=False)
        except ValueError:
            body = None
        if body:
            found.update(SENTINEL.findall(body))
    if not found:
        return

    for s in found:
        k = KEYS.get(s)
        why = None
        if k is None:
            why = "unknown sentinel"
        elif k["role"] != role:
            why = "key not for this role"
        elif not (_host_ok(dialed, k["hosts"]) and _host_ok(host, k["hosts"])):
            why = "key not for this host"
        elif req.scheme != "https":
            why = "no key over plain http"
        if why:
            _emit(t="deny", name=(k or {}).get("name"), key_role=(k or {}).get("role"), role=role, host=host if k and _host_ok(dialed, k["hosts"]) else dialed, path=path, why=why)
            _deny(flow, why)
            return

    for s in found:
        k = KEYS[s]
        for name, v in list(req.headers.items(multi=True)):
            if s in v:
                req.headers.set_all(name, [x.replace(s, k["value"]) for x in req.headers.get_all(name)])
        for name in list(req.query.keys()):
            vals = req.query.get_all(name)
            if any(s in x for x in vals):
                req.query.set_all(name, [x.replace(s, k["value"]) for x in vals])
        if body and s in body:
            body = body.replace(s, k["value"])
            req.set_text(body)
        _emit(t="use", name=k["name"], key_role=k["role"], role=role, host=dialed, path=path)
