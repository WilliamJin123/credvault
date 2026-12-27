---
title: "One S3 object for all logins: conditional PUT, local write-ahead log"
status: current
date: 2026-12-27
area: Data
replaces: [2026-09-22-shared-store-is-truth, 2026-09-22-credential-history-in-ssm]
replaced_by: []
covers: [src/vault.ts, src/login-doc.ts, src/login-remote.ts]
verified: 1d83841
sources: [designs/2026-12-27-one-login-file-in-s3.md, WA-1894, WA-1895, "William 2026-12-27 (\"go and build it\")"]
---
## Problem

A login was several SSM rows, and SSM has no update-if-unchanged: a save could stop halfway, and two machines could write over each other. Three reviews of 800 lines of sync rules each found another case.

## Options

- A: patch the four open cases on SSM: least change, but a save can still stop halfway.
- B: one S3 object per login: a bad write hurts one login, but a role move or a rename touches two objects and can stop halfway.
- C: one S3 object with all logins (picked).
- D: DynamoDB with conditional writes: a new substrate, no gain at 846 logins and a few saves a minute.

## Choice

C. Ranked: no login lost, then works offline, then cost. Every save, of one login or several, is one conditional PUT ([optimistic concurrency control](../how-it-works/optimistic-concurrency-control.md)); an edit is in a sealed local write-ahead log before a put returns. That log is a folder of numbered states, changed by [compare-and-swap with `link`](../how-it-works/local-login-folder.md), not a file under a lock: a stale lock let two processes in, and an edit was lost. The object holds the history, 100 states a login. A bad write could hurt every login, so a guard compares each new document with the last, and the bucket keeps old versions. Two edits of one field are a clash for a person, never a silent winner. A login that nobody read is not put over one that is there without `replace`. Env values and API keys stay in SSM, with `syncedEnvStore` in front, as before.

## When to switch

- The object passes 5 MB compressed (20 KB at the start).
- Saves come at about one a second: they then lose the race to each other. Then D.
