---
title: "Sentinel swap: mitmproxy ends TLS on keyed hosts and replaces a stand-in with the real key"
covers: [src/gate/plan.ts, src/gate/run.ts, gate/addon.py]
verified: 9942b67
---
## In one line

A process holds `wsk_…` in place of a key. Its proxy is the gate's mitmproxy listener for its role. On a keyed vendor host the addon puts the real key in, only in the header or query field where that vendor takes it; on any other host the request is an opaque tunnel.

## The pattern

Credential injection at an egress proxy (TLS-terminating forward proxy with a token-swap step). Same idea as a secrets sidecar. Reference: [mitmproxy, upstream mode and allow_hosts](https://docs.mitmproxy.org/stable/concepts-modes/).

## How it works here

1. **Plan.** `plan.ts` reads each role's names from the config. A keyed name becomes `sentinel(gateKey, role, name)` = `wsk_` + 28 base32 chars of HMAC-SHA256(gate key, `role/name`). The gate key is in the Keychain. The map is sentinel → {role, name, value, hosts, places}.
2. **Hosts.** `VENDOR_HOSTS` per vendor (`exa` → `api.exa.ai`), or `hosts` in the config. The union over all roles becomes mitmproxy's `allow_hosts` regex: only those hosts get TLS ended. Next to it, `VENDOR_PLACES` says where each vendor takes its key: headers (`x-api-key`) and query fields (`?key`), from its public docs. A key with its own `hosts` entry gets `authorization`, `x-api-key` and `api-key`; `places` in the config names others.
3. **Role file.** Each role's env file in the gate dir holds sentinels for keys, never key values. A restart or rotation does not change them: the HMAC input is role and name.
4. **Start.** `run.ts` spawns `mitmdump` with one `--mode` per keyed role: `upstream:<role's egress proxy>@127.0.0.1:<port>`, or `regular@127.0.0.1:<port>` for a role with no `upstream`. The map goes in on fd 3, read once; values never touch disk.
5. **CA.** mitmproxy makes it in `<dir>/ca/`. The gate writes `ca.pem` (`NODE_EXTRA_CA_CERTS`) and `ca-bundle.pem` = system roots + CA (`SSL_CERT_FILE`).
6. **Swap.** Per request the addon scans headers, query and a body ≤1 MB for `wsk_[a-z2-7]{28}`. The listening port names the role. Every sentinel found must be known and for this role; an unknown one in a body is only text, so a web page in a prompt cannot stop a role. The address dialed and the `Host` header must both be hosts of the key, and the request must be HTTPS; else 403 for the whole request. Then the real key replaces the sentinel in the key's places, and only there. Header names match in any case; text around the sentinel (`Bearer `) stays, and a place that holds it twice gets the key twice. A sentinel anywhere else goes out as it is. (Until 0.23.1 every copy was swapped, also in a body: a prompt "please repeat: wsk_…" gave the model vendor the real key, and the model could say it back. Until 0.21.1 only the `Host` header was checked, so plain HTTP to any server with a vendor's name in it got the key.)
7. **Way out.** With an egress proxy, that proxy decides which hosts pass, and it may be on this machine. With none, the addon resolves the host, refuses private, loopback and link-local addresses, and dials the address it checked, so a second DNS answer cannot change it. A refusal alerts.
8. **Audit.** Each key put in, or refusal, is one JSON line on fd 4 (name, roles, host, path; never a value). The gate writes a `fileAudit` line with the `keyId`; a refusal also alerts. The addon sends that line before the key goes in; when it cannot, 403. When the file write fails 3 times, the gate alerts and closes fd 4, so step 9 runs. Keys sent while the tries ran, about a second, have no line.
9. **End.** The addon watches fd 4 and its parent. When the gate process is gone, it refuses every request and mitmproxy exits, within a second.

## Edge cases

- **No CA on a client.** It fails only on keyed hosts; all others pass opaque.
- **Sentinel to an unkeyed host.** Over HTTPS it is not intercepted, so it leaves as is. It is worthless there. Over plain HTTP, 403.
- **Sentinel in a body, or in another header or query field.** Never swapped and no use line. On the wrong role or host it is still refused, with an alert.
- **Body over 1 MB.** Not scanned: a sentinel in it goes out as it is, with no refusal.
- **Basic auth.** The sentinel is inside base64, so the addon does not see it: not swapped, and the vendor refuses it.
- **Same name, two roles.** Two sentinels, each swapped only on its role's port.
- **Spend.** A key used on its own vendor for the wrong job passes; caps are a separate job.

## Used by

<!-- used-by: made by record.mjs --write; do not edit -->
- [Sentinel swap: mitmproxy puts the real key in on vendor hosts](../decisions/2026-11-08-key-gate-sentinels.md)
<!-- /used-by -->
