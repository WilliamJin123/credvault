---
title: "No silent overwrite: a new value needs an explicit `replace`"
status: current
date: 2026-11-05
area: Data
replaces: []
replaced_by: []
covers: [src/env-store.ts, src/keys.ts]
verified: e80b185
sources: [designs/2026-11-05-no-silent-overwrite.md]
---
## Problem

An agent wrote `CLOUDFLARE_API_TOKEN` twice with wrong values; env file and SSM took both.

## Options

- A. The store refuses; `put` throws unless `replace`. (picked)
- B. Guards at each surface: the next surface forgets.
- C. Append only, a pointer names the current value: every reader learns the pointer; a token refresh makes a label an hour.
- D. An owner per name: an agent's `keep` is a flow too, so the bad write passes.

## Choice

`put` refuses a different value on a held name with `WouldReplace` (name, held length, where; no value); the same value passes. Code that owns a name (refresh, projection, the vault's rows) passes `replace: true`; a grep lists each. Surfaces confirm in two phases: refuse and describe, then `--confirm`. A second vendor key gets a new address; a new secret at a held address needs `previous`. SSM `remove` copies to `removed/NAME` first, since SSM's delete takes every version. Priorities: no key lost without a yes > re-mints run with no person > one rule in one place > few caller changes.

## When to switch

Not recorded. The read-then-write race: [version check](2026-12-03-ssm-write-version-check.md).
