---
title: "No silent overwrite: the store refuses another value unless the caller says `replace`"
status: current
date: 2026-11-05
area: Data
replaces: []
replaced_by: []
covers: [src/env-store.ts, src/keys.ts]
verified: c69315d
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

`put` on a name with another value throws `WouldReplace` (name, held length, where; no value). The same value is no replace. Code that owns a name (a refresh, the projection, a push that kept history) says `replace: true`; a grep lists every one. Surfaces ask in two phases: refuse and describe, then the same command with `--confirm`. A second key of a vendor is a new vault address, never a put on the old one; a new secret at a held address needs `previous`. `remove` on SSM copies the value to `removed/NAME` first: SSM's delete takes every version. Priorities: no key lost without a yes > re-mints run with no person > one rule in one place > few caller changes.

## When to switch

Not recorded. Gap: SSM has no conditional put; two writers in the same second both pass.
