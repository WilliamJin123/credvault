---
title: "Key gate: processes hold sentinels; mitmproxy swaps in the key on its vendor hosts"
status: current
date: 2026-11-08
area: Trust
replaces: []
replaced_by: []
covers: [src/gate/run.ts, src/gate/plan.ts, gate/addon.py]
verified: c69315d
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

Each role's env holds `wsk_` + base32(HMAC-SHA256(gate key, role, name)): stable across restarts and rotations. `credvault gate` holds the real keys in memory and runs `mitmdump`, one listener per role, upstream to the role's egress proxy. The addon ([sentinel swap](../how-it-works/sentinel-swap.md)) ends TLS only on keyed vendor hosts and swaps a sentinel in a header, the query or the body. A sentinel on another role or host: 403 and an alert. Every swap and refusal is an audit line with the `keyId`. Other hosts pass as opaque tunnels, no CA needed. Priorities: one owner for a key's life > reuse outside wren > one policy file > little code.

## When to switch

Not recorded. It does not stop misuse of a key on its own vendor (spend).
