# credvault timeline

<!-- timeline: made by record.mjs --write; do not edit -->

Each choice as problem → card, oldest first, by area. Indented: a later card that replaces or extends the one above. The why and the options are in each card; the front page is [ARCHITECTURE.md](ARCHITECTURE.md).

## Data

- **2026-09-22** A wrong write must be undone.
  → [SSM versions as history: one parameter per site, old state saved first](decisions/2026-09-22-credential-history-in-ssm.md) (replaced)
- **2026-09-22** A login or token minted on one machine must be on every machine, with no pull chore, and work offline.
  → [SSM as source of truth; local file is the offline copy](decisions/2026-09-22-shared-store-is-truth.md) (replaced)
  - **2026-12-27** replaces: A login was several SSM rows, and SSM has no update-if-unchanged: a save could stop halfway, and two machines could write over each other. Three reviews of 800 lines of sync rules each found another case.
    → [One S3 object for all logins: conditional PUT, local write-ahead log](decisions/2026-12-27-logins-one-s3-object.md)
- **2026-10-19** Vendors have many keys (per owner, purpose, spend state). Flat env names (`EXA_API_KEY_3`) hold no owner, purpose, history or audit.
  → [API keys as vault rows; env names a one-way projection](decisions/2026-10-19-api-keys-in-the-vault.md)
- **2026-11-05** Six scoped Cloudflare tokens moved into the vault. As ring keys, the projection made them one pool (`CLOUDFLARE_API_KEY_1..n`), but each token does a different job.
  → [Key rings: a key with its own env name joins no ring](decisions/2026-11-05-env-named-keys-out-of-ring.md)
- **2026-11-05** An agent wrote `CLOUDFLARE_API_TOKEN` twice with wrong values; env file and SSM took both.
  → [No silent overwrite: a new value needs an explicit `replace`](decisions/2026-11-05-store-refuses-overwrite.md)
  - **2026-12-03** extends: `put` reads, judges, then writes. SSM has no update-if-version, so a write that lands between the read and the write is clobbered unseen.
    → [SSM writes: create-only for a new name, version check on an update](decisions/2026-12-03-ssm-write-version-check.md)

## Trust

- **2026-09-22** Every use of a secret must be on record, and an edit to the record must show.
  → [Every use audited: a hash-chained file; canary credentials that alert on read](decisions/2026-09-22-hash-chained-audit-canaries.md)
- **2026-09-22** Logins must sit on the laptop for offline use and stay unreadable to a process that only reads files.
  → [AES-256-GCM sealed file; seal key in the macOS Keychain](decisions/2026-09-22-sealed-file-keychain-key.md)
- **2026-09-30** One app serves many owners; one owner's code must not read another's secrets.
  → [STS session tags: many owners on one IAM role, scoped by policy](decisions/2026-09-30-owners-tag-scoped-sessions.md)
- **2026-11-08** Agents, CLIs and daemons held real API keys in env. A prompt-injected agent or a dependency beacon could send one anywhere.
  → [Sentinel swap: mitmproxy puts the real key in on vendor hosts](decisions/2026-11-08-key-gate-sentinels.md)
- **2026-11-11** A locked role's signed-out reads must leave by a residential IP, not the home IP, and the role must not hold the vendor's login.
  → [Read relay: loopback proxy to a residential vendor inside the gate](decisions/2026-11-11-read-relay-in-gate.md)

<!-- /timeline -->
