---
title: "SSM as source of truth; local file is the offline copy"
status: current
date: 2026-09-22
area: Data
replaces: []
replaced_by: []
covers: [src/credentials.ts, src/env-store.ts]
verified: 86151c9
sources: [commit 052c266, commit 1488794, commit 4375595, commit 9757bf6]
---
## Problem

A login or token minted on one machine must be on every machine, with no pull chore, and work offline.

## Options

- Push and pull by hand: a machine forgets to pull.
- Shared store as truth, local copy in front. (picked)

## Choice

`syncedCredentials`: a read checks the site's own SSM rows (GetParameters by name, no value read) and reads values only for a site that changed; the full listing takes 24 to 39 s at 2,000 names, past the 3 s timeout, so no read or push waits for it; `versionsFile` lets other processes trust the copy. A store with no change times is re-read every 60 s. 3 s timeout; writes land in both. `syncedEnvStore` writes local first, so a mint is never lost; a refused shared write is remembered in `unshared` and sent by the next put or `share()`. `syncedCredentials` does the same per site, and an unshared site is answered from the local copy: the older shared one never replaces it. Each SSM version is decrypted once per process: every read is a KMS request, billed past 20k a month.

## When to switch

Not recorded.
