---
title: "Read relay: a loopback proxy to a residential vendor; its login stays in the gate"
status: current
date: 2026-11-11
area: Trust
replaces: []
replaced_by: []
covers: [src/gate/relay.ts, src/gate/usage.ts]
verified: c69315d
sources: [commit d525417, commit 0e37332]
---
## Problem

A locked role's signed-out reads must leave by a residential IP, not the home IP, and the role must not hold the vendor's login.

## Options

Not recorded.

## Choice

With `relay` in the config, the gate opens a loopback proxy. The client's proxy user is a session id, not a secret; each session keeps one sticky vendor port (one exit IP). No user: the vendor's rotating port. TLS passes through. Each tunnel's bytes go to `relay-usage.jsonl`; an `ALERT read relay` line each time a UTC day passes `relay.alertGb` (default 0.5); `credvault gate usage` prints spend by day and site.

## When to switch

Not recorded.
