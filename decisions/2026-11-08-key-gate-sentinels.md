---
title: "Sentinel swap: mitmproxy puts the real key in on vendor hosts"
status: current
date: 2026-11-08
area: Trust
replaces: []
replaced_by: []
covers: [src/gate/run.ts, src/gate/plan.ts, gate/addon.py]
verified: e80b185
sources: [designs/2026-11-08-gate.md]
---
## Problem

Agents, CLIs and daemons held real API keys in env. A prompt-injected agent or a dependency beacon could send one anywhere.

## Options

- E1. srt proxy-only mode: ends TLS on every host; cannot set `x-api-key`; no upstream proxy.
- E2. mitmproxy upstream to the role's smokescreen, TLS ended on keyed hosts only. (picked)
- E3. A base-URL gateway (Caddy, LiteLLM): every SDK needs a base URL; misses site OAuth tokens.
- E4. srt wraps each process: Seatbelt cannot nest.
- Code home: credvault (picked) vs wren `packages/egress` vs autobrowse.

## Choice

Each role's env holds a surrogate credential (sentinel), `wsk_` + base32(HMAC-SHA256(gate key, role, name)): stable across restarts and rotations. `credvault gate` keeps the real keys in memory and runs `mitmdump`, one listener per keyed role, upstream to the role's egress proxy. The addon swaps a sentinel only on keyed vendor hosts, and there only in the header or query field where that vendor takes its key (`VENDOR_PLACES`, or `places` in the config): in a prompt it stays a sentinel, so a model cannot be asked to say the key. Other hosts pass as opaque tunnels ([sentinel swap](../how-it-works/sentinel-swap.md)). A wrong role or host, or plain HTTP: 403, an alert and an audit line. Priorities: one owner for a key's life > reuse outside wren > one policy file > little code.

Since 2026-12-21 a role may have no egress proxy: the gate then sends straight out and the addon refuses private addresses itself. Weaver runs this way. Its smokescreen allowed every public host, so the process only added the private-address check and a log of each host.

## When to switch

Not recorded. It does not stop misuse of a key on its own vendor (spend).
