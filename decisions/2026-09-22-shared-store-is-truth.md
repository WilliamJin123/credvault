---
title: "SSM is the truth; the local file is the offline copy, re-read only on change"
status: current
date: 2026-09-22
area: Data
replaces: []
replaced_by: []
covers: [src/credentials.ts, src/env-store.ts]
verified: c69315d
sources: [commit 052c266, commit 1488794, commit 4375595, commit 9757bf6]
---
## Problem

A login or token minted on one machine must be on every machine, with no pull chore, and work offline.

## Options

- Push and pull by hand: a machine forgets to pull.
- Shared store as truth, local copy in front. (picked)

## Choice

`syncedCredentials`: a read checks the SSM listing (no value read) and reads values only for a site that changed; `versionsFile` lets other processes trust the copy. A store with no change times is re-read every 60 s. 3 s timeout; writes land in both. `syncedEnvStore` writes local first, so a mint is never lost; a refused shared write is remembered in `unshared` and sent by the next put or `share()`. Each SSM version is decrypted once per process: every read is a KMS request, billed past 20k a month.

## When to switch

Not recorded.
