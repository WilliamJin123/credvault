---
title: "SSM as source of truth; local file is the offline copy"
status: replaced
date: 2026-09-22
area: Data
replaces: []
replaced_by: [2026-12-27-logins-one-s3-object]
covers: [src/credentials.ts, src/synced.ts, src/env-store.ts]
verified: 86151c9
sources: [commit 052c266, commit 1488794, commit 4375595, commit 9757bf6]
---
## Problem

A login or token minted on one machine must be on every machine, with no pull chore, and work offline.

## Options

- Push and pull by hand: a machine forgets to pull.
- Shared store as truth, local copy in front. (picked)

## Choice

`syncedCredentials`: a read checks the site's own SSM rows (GetParameters by name, no value read) and reads values only for a site that changed; the full listing takes 24 to 39 s at 2,000 names, past the 3 s timeout, so no read or push waits for it; `versionsFile` lets other processes trust the copy. 3 s timeout; writes land in both. `syncedEnvStore` writes local first, so a mint is never lost; a refused shared write is remembered in `unshared` and sent by the next put or `share()`. `syncedCredentials` (`src/synced.ts`) keeps its own list of waiting writes and five rules, written at the top of that file. A put is a change, not a login: the fields its caller changed since the read, laid onto the login that is here by then and onto the shared one. It is marked with those fields and the shared version it went onto, and stops waiting only after a read-back. A field that another machine changed since that version is not written over: the clash is reported, both copies stay, one command picks. SSM checks no version on a write, so a clash inside one round trip is found after the fact, not prevented (the history has the other value). Two drafts failed an adversarial review: clocks and the history let an older login win (0.19.0); a version check of the whole login let a stale edit through (its caller reads again just before it writes) and stopped two processes of one machine that overlap. Each SSM version is decrypted once per process: every read is a KMS request, billed past 20k a month.

## When to switch

When clashes between machines become common: one SSM parameter per site that holds the whole login (as `history/SITE` already does) makes a write one step and its version one number. It costs a move of about 850 logins and of every reader of the `CRED_*` rows.
