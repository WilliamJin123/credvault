---
title: "SSM versions as history: one parameter per site, old state saved first"
status: replaced
date: 2026-09-22
area: Data
replaces: []
replaced_by: [2026-12-27-logins-one-s3-object]
covers: [src/history.ts, src/credentials.ts]
verified: c69315d
sources: [commit 8ccf342]
---
## Problem

A wrong write must be undone.

## Options

- A: SSM parameter versions as history (100 kept); the old state is written first, nothing is deleted (picked).
- B: an own history table or file: unlimited depth, but a second store to keep in step with SSM.
- C: a secrets manager with built-in versions (AWS Secrets Manager, Vault): the same idea, $0.40 a secret a month or a server to run.

Backfilled 12-03 from the card's own constraints; the design docs kept no comparison.

## Choice

`ssmCredentialHistory(ssm, path)`: each site is one parameter; each change is a version (SSM keeps 100). A push writes what the store held, then what it writes. A push that cannot keep the old state writes nothing. It never deletes. `versions` names the fields that changed, never values.

## When to switch

Past 100 changes per site: SSM drops the oldest.
