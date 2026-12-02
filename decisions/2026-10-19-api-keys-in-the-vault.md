---
title: "API keys are vault rows; env names are a one-way projection in ring order"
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

Not recorded.

## Choice

A key is `site@account` with owner, purposes, status (`live`, `spent` until a date, `revoked`), cap and `previous`. `envKeys(store)` keeps one JSON row per key in its own SSM path: SSM's versions are its history. `keysFor` is the one ring order: the purpose's key, then `default`, then by `madeAt`. `projectKeys` writes `<BASE>_API_KEY`, `_1..n`, `NUM_<BASE>`; `projectionDiff` lists drift as ids. `put` refuses a purpose another live key of the vendor and owner holds; `movePurposes` is the explicit move. `keyId` = 12 hex of sha256 names a key in logs.

## When to switch

Not recorded.
