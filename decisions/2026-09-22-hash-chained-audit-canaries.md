---
title: "Every use audited: a hash-chained file; canary credentials that alert on read"
status: current
date: 2026-09-22
area: Trust
replaces: []
replaced_by: []
covers: [src/audit.ts, src/chain.ts, src/canary.ts]
verified: c69315d
sources: [commit df633ba, designs/briefs/2026-10-19-api-keys.md]
---
## Problem

Every use of a secret must be on record, and an edit to the record must show.

## Options

- Signatures per use: the reader holds the signing key.
- A hash chain per line, plus canary credentials (honeytokens). (picked)

## Choice

`fileAudit(path)`: one line per use, allowed or refused, each with the hash of the line before. `verifyChain` finds any edit. `canaryStore(store)`: a read of a tripwire credential writes a line, tells a person and throws. Use counts come from the audit, never a stored counter: a write per use would be an SSM write per API call.

## When to switch

Not recorded.
