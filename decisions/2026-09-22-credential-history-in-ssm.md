---
title: "History: one SSM parameter per site, a version per change; a push saves the old state first"
status: current
date: 2026-09-22
area: Data
replaces: []
replaced_by: []
covers: [src/history.ts, src/credentials.ts]
verified: c69315d
sources: [commit 8ccf342]
---
## Problem

A wrong write must be undone.

## Options

Not recorded.

## Choice

`ssmCredentialHistory(ssm, path)`: each site is one parameter; each change is a version (SSM keeps 100). A push writes what the store held, then what it writes. A push that cannot keep the old state writes nothing. It never deletes. `versions` names the fields that changed, never values.

## When to switch

Past 100 changes per site: SSM drops the oldest.
