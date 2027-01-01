# credvault key gate: mitmproxy addon. Swaps a sentinel for its real key on the key's hosts only, and
# there only in the header or query field that takes the key: a model asked to repeat its prompt has no key to say.
# fd 3 in: the map (JSON, read once). fd 4 out: one JSON line per sentinel swapped or refused. Values never go out.
# When the gate is gone nobody writes the audit: every request is refused and this process ends.
import asyncio
import ipaddress
import json
import os
import re
import select
import socket
import threading

from mitmproxy import http

SENTINEL = re.compile(r"wsk_[a-z2-7]{28}")
BODY_MAX = 1 << 20

with os.fdopen(3, "r") as f:
    _MAP = json.load(f)
PORTS = {int(p): r for p, r in _MAP["ports"].items()}
KEYS = _MAP["keys"]  # sentinel -> {role, name, value, hosts, places}
EVENTS = 4
PARENT = os.getppid()
_lost = False  # an event could not be written


def _gone(wait: float = 0) -> bool:
    # The gate never writes to EVENTS, so readable means that its end is closed.
    return _lost or os.getppid() != PARENT or bool(select.select([EVENTS], [], [], wait)[0])


def _watch() -> None:
    while not _gone(1):
        pass
    os._exit(1)  # not a clean shutdown: that waits for open connections


threading.Thread(target=_watch, daemon=True).start()


def _host_ok(host: str, hosts: list) -> bool:
    for h in hosts:
        if h == host or (h.startswith("*.") and host.endswith(h[1:])):
            return True
    return False


def _emit(**e) -> bool:
    global _lost
    line = (json.dumps(e) + "\n").encode()
    try:
        while line:
            line = line[os.write(EVENTS, line):]
    except OSError:
        _lost = True
    return not _lost


def _deny(flow: http.HTTPFlow, why: str) -> None:
    flow.response = http.Response.make(403, f"credvault gate: {why}\n".encode(), {"content-type": "text/plain"})


def _public(ip: str) -> bool:
    a = ipaddress.ip_address(ip.split("%", 1)[0])
    a = getattr(a, "ipv4_mapped", None) or a
    return a.is_global and not a.is_multicast


async def server_connect(data) -> None:
    # A role with no egress proxy: public addresses only (SSRF). The checked address is the one dialed.
    server = data.server
    if _gone():
        server.error = "credvault gate: the gate is gone"
        return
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
    if _gone():
        _deny(flow, "the gate is gone")
        return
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
    if req.raw_content and len(req.raw_content) <= BODY_MAX:
        try:
            body = req.get_text(strict=False)
        except ValueError:
            body = None
        if body:
            # One that is not in the map is only text: a web page in a prompt can hold it, and no key goes in a body.
            found.update(s for s in SENTINEL.findall(body) if s in KEYS)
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

    # The key's own places that hold its sentinel. One anywhere else (a body, too) goes out as it is, worth nothing.
    swaps = []
    for s in found:
        k = KEYS[s]
        headers = {n for n, v in req.headers.items(multi=True) if s in v and n.lower() in k["places"]}
        fields = {n for n, v in req.query.items(multi=True) if s in v and f"?{n}" in k["places"]}
        if headers or fields:
            swaps.append((s, k, headers, fields))

    # Every audit line is on its way before the first key is in the request.
    for _, k, _, _ in swaps:
        if not _emit(t="use", name=k["name"], key_role=k["role"], role=role, host=dialed, path=path):
            _deny(flow, "no audit line, no key")
            return

    for s, k, headers, fields in swaps:
        for part, names in ((req.headers, headers), (req.query, fields)):
            for name in names:
                part.set_all(name, [x.replace(s, k["value"]) for x in part.get_all(name)])
