---
title: "A key with its own env name and no purpose is in no ring"
status: current
date: 2026-11-05
area: Data
replaces: []
replaced_by: []
covers: [src/keys.ts]
verified: c69315d
sources: [designs/2026-11-05-no-silent-overwrite.md, commit 3dd05f1]
---
## Problem

Six scoped Cloudflare tokens moved into the vault. As ring keys, the projection made them one pool (`CLOUDFLARE_API_KEY_1..n`), but each token does a different job.

## Options

- A `ring: false` field per key: one more field to set right.
- Leave the tokens flat: no labels, ids or audit.
- Copy as is: pool names for scoped tokens.
- `env` names and no purpose → out of the ring. (picked)

## Choice

`inRing(key)` is false for a key with `env` names and no purposes; such a key fills only its own names. A purpose puts it back. One env name, one key per owner. The Cloudflare tokens are `cloudflare@api`, `@access`, `@tunnel`, `@tunnel-admin`, `@wren-saas`, `@wren-workers`.

## When to switch

Not recorded.
