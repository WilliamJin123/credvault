---
title: "At rest: AES-256-GCM sealed file, seal key in the macOS Keychain, one item per app"
status: current
date: 2026-09-22
area: Trust
replaces: []
replaced_by: []
covers: [src/cipher.ts, src/credentials.ts]
verified: c69315d
sources: [commit df633ba, README.md]
---
## Problem

Logins must sit on the laptop for offline use and stay unreadable to a process that only reads files.

## Options

Not recorded.

## Choice

`fileCredentials(path, aesGcmCipher(keychainKey({ service })))`: a 0600 JSON file, sealed with AES-256-GCM. The key is made on first use and kept in the Keychain. A file opened without its key fails loudly, never as a parse error. Each app has its own Keychain item, SSM path and env prefix. `envCredentials` reads the same logins from env for containers, read only.

## When to switch

Not recorded.
