---
title: "Read relay: loopback proxy to a residential vendor inside the gate"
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

- A: a loopback proxy inside the gate to a residential vendor, sticky port per session, bytes logged (picked): the role never holds the vendor login.
- B: give the role the proxy URL with credentials: no gate code, but the secret leaves the gate.
- C: read from a cloud egress IP: free, but datacenter IPs get blocked on signed-out reads.

Backfilled 12-03 from the card's own constraints; the design docs kept no comparison.

## Choice

With `relay` in the config, the gate opens a loopback proxy. The client's proxy user is a session id, not a secret; each session keeps one sticky vendor port (one exit IP). No user: the vendor's rotating port. TLS passes through. Each tunnel's bytes go to `relay-usage.jsonl`; an `ALERT read relay` line each time a UTC day passes `relay.alertGb` (default 0.5); `credvault gate usage` prints spend by day and site.

## When to switch

Not recorded.
