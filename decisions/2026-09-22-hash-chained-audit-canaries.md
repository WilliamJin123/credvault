---
title: "Every use audited: a hash-chained file; canary credentials that alert on read"
status: current
date: 2026-09-22
area: Trust
replaces: []
replaced_by: []
covers: [src/audit.ts, src/chain.ts, src/canary.ts]
verified: e80b185
sources: [commit df633ba, designs/briefs/2026-10-19-api-keys.md]
---
## Problem

Every use of a secret must be on record, and an edit to the record must show.

## Options

- Signatures per use: the reader holds the signing key.
- A hash chain per line, plus canary credentials (honeytokens). (picked)

## Choice

`fileAudit(path)`: one line per use, allowed or refused, each with the hash of the line before. `verifyChain` finds an edit, a dropped or a moved line; not a cut tail, nor a chain made again. Each append takes the file's lock and reads the last hash again when another process wrote (since 0.22.0: before, each process kept its own last hash, and autobrowse's audit had 1,089 breaks in 9,689 rows). `canaryStore(store)`: a read of a tripwire credential writes a line, tells a person and throws. Use counts come from the audit, never a stored counter: a write per use would be an SSM write per API call.

## When to switch

The record must stand against somebody who can write the file: then a copy of the last hash goes off this machine.
