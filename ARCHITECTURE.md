# credvault architecture

A library and CLI for the credentials an automation signs in with: logins, API keys and tokens.

- **At rest:** logins in one S3 object, API keys and env values in AWS SSM; in front of each, a local file (logins sealed, key in the Keychain).
- **Use:** every use is a line in a hash-chained audit. The key gate keeps real API keys out of processes.
- **Users:** autobrowse imports it; no UI.

Each card in `decisions/` is one hard-to-change choice (an ADR). This page is the Q&A index; each answer links the current card.

<!-- sets: architecture-record-questions -->

## Runtime

- **AQ-1 Topology** An npm library in each app's process, plus one long-lived process, `credvault gate`, with mitmdump under it [gate](decisions/2026-11-08-key-gate-sentinels.md).
- **AQ-2 Ownership and dependencies** Owns sealing, sync, history, the key vault, the audit and the gate. Depends on S3, SSM, KMS and the Keychain [logins](decisions/2026-12-27-logins-one-s3-object.md), [seal](decisions/2026-09-22-sealed-file-keychain-key.md).
- **AQ-3 Invariants** Values never go into argv, logs or errors; listings hold names only [seal](decisions/2026-09-22-sealed-file-keychain-key.md). No env value is replaced without `replace` [overwrite](decisions/2026-11-05-store-refuses-overwrite.md). A login edit is on this disk before it is sent, and lands whole or not at all [logins](decisions/2026-12-27-logins-one-s3-object.md).
- **AQ-4 Durable execution** N/A: no jobs.
- **AQ-5 Queues and claims** No job queue. Login edits wait in a sealed local write-ahead log until S3 has them [logins](decisions/2026-12-27-logins-one-s3-object.md). A refused SSM write waits in `unshared` (names, and a `replace` with its version and time; no values) until the next put or `share()` [overwrite](decisions/2026-11-05-store-refuses-overwrite.md).
- **AQ-6 Ordering and mutual exclusion** Optimistic concurrency control: logins by `If-Match` on one S3 object, merged by field [logins](decisions/2026-12-27-logins-one-s3-object.md); SSM values by a version check after the write, `WriteRaced` on a gap [version check](decisions/2026-12-03-ssm-write-version-check.md). Between processes: compare-and-swap on a folder for logins, a file lock for the rest.
- **AQ-7 Leases and dead-worker recovery** N/A: no workers. The app's launchd runs the gate [gate](decisions/2026-11-08-key-gate-sentinels.md).
- **AQ-8 Dead letters** No DLQ. A login edit that clashes stays in the log until a person runs `share` or `take` [logins](decisions/2026-12-27-logins-one-s3-object.md). An SSM write whose value changed meanwhile throws `WouldReplace` [overwrite](decisions/2026-11-05-store-refuses-overwrite.md).
- **AQ-9 Idempotent retries** Each login edit has a random id, made once; the id in the history says it landed [logins](decisions/2026-12-27-logins-one-s3-object.md). An SSM put of the same value is no replace [overwrite](decisions/2026-11-05-store-refuses-overwrite.md).

## Data

- **AQ-10 Store of record** S3: one gzip JSON object with all logins and their history [logins](decisions/2026-12-27-logins-one-s3-object.md). SSM: a SecureString per env name, a JSON row per API key [keys](decisions/2026-10-19-api-keys-in-the-vault.md). Env-named keys fill only their name [out of ring](decisions/2026-11-05-env-named-keys-out-of-ring.md). Local files: copies.
- **AQ-11 Tenant isolation** ABAC: one IAM role; an STS session tagged `owner` reaches only its own path [owners](decisions/2026-09-30-owners-tag-scoped-sessions.md). Each app has its own Keychain item, path and env prefix [seal](decisions/2026-09-22-sealed-file-keychain-key.md).
- **AQ-12 Format changes** Credentials and keys are zod schemas; new fields are optional. The login file passes unknown fields through; a higher `format` is read-only [logins](decisions/2026-12-27-logins-one-s3-object.md). Vault names are frozen: a rename strands data [seal](decisions/2026-09-22-sealed-file-keychain-key.md).
- **AQ-20 Partitioning** By owner: an STS session tag scopes each owner's paths; its own login object [owners](decisions/2026-09-30-owners-tag-scoped-sessions.md). By app: its own Keychain item, path and env prefix [seal](decisions/2026-09-22-sealed-file-keychain-key.md).

## Outside

- **AQ-13 Outside services** AWS S3 [logins](decisions/2026-12-27-logins-one-s3-object.md); SSM, KMS, STS [version check](decisions/2026-12-03-ssm-write-version-check.md). A residential proxy vendor behind the read relay [relay](decisions/2026-11-11-read-relay-in-gate.md).
- **AQ-14 Caps** `onBusy` past 100 login saves an hour [logins](decisions/2026-12-27-logins-one-s3-object.md). Each SSM version decrypts once per process [version check](decisions/2026-12-03-ssm-write-version-check.md). Relay GB alert per day [relay](decisions/2026-11-11-read-relay-in-gate.md). A per-key `cap` field, not enforced here [keys](decisions/2026-10-19-api-keys-in-the-vault.md).
- **AQ-15 Secrets** The seal key and the gate key in the Keychain [seal](decisions/2026-09-22-sealed-file-keychain-key.md). Processes hold sentinels [gate](decisions/2026-11-08-key-gate-sentinels.md).
- **AQ-16 Human approval** A replace needs a person's yes at the surface; code that owns a name says `replace: true` [overwrite](decisions/2026-11-05-store-refuses-overwrite.md).

## Run and change

- **AQ-17 Release** npm publish on a version bump; apps pin it. A pre-push hook (`.githooks`, set by `prepare`) runs lint and types [keys](decisions/2026-10-19-api-keys-in-the-vault.md).
- **AQ-18 Settings** Store paths and prefixes are arguments from the app; the gate takes `--config <file>` [gate](decisions/2026-11-08-key-gate-sentinels.md).
- **AQ-19 Observability** `status()` lists login edits that wait [logins](decisions/2026-12-27-logins-one-s3-object.md). The audit file (`verifyChain`) and canary alerts [audit](decisions/2026-09-22-hash-chained-audit-canaries.md). `relay-usage.jsonl`, `gate usage` [relay](decisions/2026-11-11-read-relay-in-gate.md). `projectionDiff` shows env drift [keys](decisions/2026-10-19-api-keys-in-the-vault.md).

## How it works

The mechanisms the cards name, explained step by step.

<!-- notes: made by record.mjs --write; do not edit -->

- [Compare-and-swap on a folder: how many processes share the local login state without a lock](how-it-works/local-login-folder.md): Each state is a file with the next number; a change reads n and makes n+1 with `link`, which fails when the name is taken, so two processes never write over each other and no lock can go stale.
- [Optimistic concurrency control: how a login edit reaches the S3 file](how-it-works/optimistic-concurrency-control.md): An edit is written to a log on this disk, then merged into the newest document and sent with `If-Match`; a save that lost the race reads again and merges again.
- [Sentinel swap: mitmproxy ends TLS on keyed hosts and replaces a stand-in with the real key](how-it-works/sentinel-swap.md): A process holds `wsk_…` in place of a key. Its proxy is the gate's mitmproxy listener for its role. On a keyed vendor host the addon puts the real key in, only in the header or query field where that vendor takes it; on any other host the request is an opaque tunnel.

<!-- /notes -->

## Timeline

<!-- timeline: made by record.mjs --write; do not edit -->

Every choice as problem → card: [TIMELINE.md](TIMELINE.md).

### Data

- 2026-09-22 [SSM versions as history: one parameter per site, old state saved first](decisions/2026-09-22-credential-history-in-ssm.md) → 2026-09-22 [SSM as source of truth; local file is the offline copy](decisions/2026-09-22-shared-store-is-truth.md) → 2026-12-27 [One S3 object for all logins: conditional PUT, local write-ahead log](decisions/2026-12-27-logins-one-s3-object.md) (current)

<!-- /timeline -->
