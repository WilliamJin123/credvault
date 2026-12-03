---
title: "API keys as vault rows; env names a one-way projection"
status: current
date: 2026-10-19
area: Data
replaces: []
replaced_by: []
covers: [src/keys.ts]
verified: c69315d
sources: [designs/briefs/2026-10-19-api-keys.md, commit 0e7b4cb]
---
## Problem

Vendors have many keys (per owner, purpose, spend state). Flat env names (`EXA_API_KEY_3`) hold no owner, purpose, history or audit.

## Options

- A: a key is a vault row (owner, purposes, status, cap, previous); env names are a one-way projection (picked): one ring order, drift listed by id.
- B: flat env names (`EXA_API_KEY_3`): no tooling, but no owner, purpose, history or audit.
- C: a gateway that holds the keys and rotates them (LiteLLM key manager): rotation built in, but a proxy in every call and LLM-only.

Backfilled 12-03 from the card's own constraints; the design docs kept no comparison.

## Choice

A key is `site@account` with owner, purposes, status (`live`, `spent` until a date, `revoked`), cap and `previous`. `envKeys(store)` keeps one JSON row per key in its own SSM path: SSM's versions are its history. `keysFor` is the one ring order: the purpose's key, then `default`, then by `madeAt`. `projectKeys` writes `<BASE>_API_KEY`, `_1..n`, `NUM_<BASE>`; `projectionDiff` lists drift as ids. `put` refuses a purpose another live key of the vendor and owner holds; `movePurposes` is the explicit move. `keyId` = 12 hex of sha256 names a key in logs.

## When to switch

Not recorded.
