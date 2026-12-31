---
title: "SSM writes: create-only for a new name, version check on an update"
status: current
date: 2026-12-03
area: Data
replaces: []
replaced_by: []
extends: [2026-11-05-store-refuses-overwrite]
covers: [src/env-store.ts]
verified: e80b185
sources: [William 2026-12-03 ("credvault writers, that is definitely an issue; an optimistic lock with the inline where check")]
---
## Problem

`put` reads, judges, then writes. SSM has no update-if-version, so a write that lands between the read and the write is clobbered unseen.

## Options

- A: optimistic, in SSM (picked). A new name: `Overwrite: false`, SSM's one atomic condition; a lost create re-reads and judges again. An update: SSM returns the new version; anything but read + 1 throws `WriteRaced`, unless every version between holds this same value (the AWS client sent one write again after a lost answer). Detects, does not prevent: the clobbered value stays in SSM's history (100 versions).
- B: a version row in DynamoDB, written with `ConditionExpression: version = :read` before the SSM put: a true inline check. A second store to keep in step; a crash between the two writes leaves them apart.
- C: a lock around read-and-write (a DynamoDB lease or a Postgres advisory lock): prevents, but every writer, the Mac too, needs that store, and a dead holder blocks until its lease ends.

## Choice

A. Writes are rare and few; no value is lost, since history keeps it, and `WriteRaced` names the versions to compare. The version read skips the KMS decrypt; the value is read only when the guard needs it and the cached copy is older. `syncedEnvStore` judges both stores, then sends the shared put with the caller's `replace`, one a waiting put of this value gave, or none, so the shared store judges again.

## When to switch

`WriteRaced` shows up in the audit log, or two machines refresh one token on a schedule: B, which prevents.
