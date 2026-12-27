---
title: "AES-256-GCM sealed file; seal key in the macOS Keychain"
status: current
date: 2026-09-22
area: Trust
replaces: []
replaced_by: []
covers: [src/cipher.ts, src/credentials.ts]
verified: 1d83841
sources: [commit df633ba, README.md]
---
## Problem

Logins must sit on the laptop for offline use and stay unreadable to a process that only reads files.

## Options

- A: an AES-256-GCM sealed 0600 file, key in the macOS Keychain (picked): works offline; a process that only reads files gets ciphertext.
- B: every login in the Keychain itself: no file, but one item per field, a slow API, and Mac only.
- C: a password manager CLI (Bitwarden, 1Password `op`): vetted, but a session to unlock and a network call per read.

Backfilled 12-03 from the card's own constraints; the design docs kept no comparison.

## Choice

`fileCredentials(path, aesGcmCipher(keychainKey({ service })))`: a 0600 JSON file, sealed with AES-256-GCM. The key is made on first use and kept in the Keychain. Only "not found" makes one; `trustKeychainKey` moves it by way of a spare item (`<service>.spare`). A file opened without its key fails loudly, never as a parse error. Each app has its own Keychain item, SSM path and env prefix. `envCredentials` reads the same logins from env for containers, read only.

## When to switch

Not recorded.
