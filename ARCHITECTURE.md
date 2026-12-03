# credvault architecture

A library and CLI for the credentials an automation signs in with: logins, API keys and tokens.

- **At rest:** a sealed local file (key in the Keychain) in front of AWS SSM, the shared truth.
- **Use:** every use is a line in a hash-chained audit. The key gate keeps real API keys out of processes.
- **Users:** autobrowse, wren and the desk import it; no UI.

Each card in `decisions/` is one hard-to-change choice (an ADR). This page is the Q&A index; each answer links the current card.

<!-- sets: architecture-record-questions -->

## Runtime

- **AQ-1 Topology** An npm library in each app's process, plus one long-lived process, `credvault gate`, with mitmdump under it [gate](decisions/2026-11-08-key-gate-sentinels.md).
- **AQ-2 Ownership and dependencies** Owns sealing, sync, history, the key vault, the audit and the gate. Depends on SSM, KMS and the Keychain [truth](decisions/2026-09-22-shared-store-is-truth.md), [seal](decisions/2026-09-22-sealed-file-keychain-key.md).
- **AQ-3 Invariants** Values never go into argv, logs or errors; listings hold names only [seal](decisions/2026-09-22-sealed-file-keychain-key.md). No value is replaced without `replace` [overwrite](decisions/2026-11-05-store-refuses-overwrite.md). A push that cannot keep the old state writes nothing [history](decisions/2026-09-22-credential-history-in-ssm.md).
- **AQ-4 Durable execution** N/A: no jobs.
- **AQ-5 Queues and claims** No job queue. Retry spool: a refused SSM write waits in `unshared` (memory or a 0600 file) until the next put or `share()` [truth](decisions/2026-09-22-shared-store-is-truth.md).
- **AQ-6 Ordering and mutual exclusion** Optimistic: a new name is created with `Overwrite: false`; an update checks the version SSM returns, `WriteRaced` on a gap, the other value kept in history [version check](decisions/2026-12-03-ssm-write-version-check.md).
- **AQ-7 Leases and dead-worker recovery** N/A: no workers. The app's launchd runs the gate [gate](decisions/2026-11-08-key-gate-sentinels.md).
- **AQ-8 Dead letters** No DLQ: a write SSM refuses stays in the `unshared` spool; if the shared value changed meanwhile, `share()` throws `WouldReplace` unless `replace` is set [truth](decisions/2026-09-22-shared-store-is-truth.md).
- **AQ-9 Idempotent retries** A put of the same value is no replace [overwrite](decisions/2026-11-05-store-refuses-overwrite.md).

## Data

- **AQ-10 Store of record** SSM: a SecureString per env name, a parameter per credential and history site, a JSON row per API key [truth](decisions/2026-09-22-shared-store-is-truth.md), [keys](decisions/2026-10-19-api-keys-in-the-vault.md). Env-named keys fill only their name [out of ring](decisions/2026-11-05-env-named-keys-out-of-ring.md). Local file: a copy.
- **AQ-11 Tenant isolation** ABAC: one IAM role; an STS session tagged `owner` reaches only its own path [owners](decisions/2026-09-30-owners-tag-scoped-sessions.md). Each app has its own Keychain item, path and env prefix [seal](decisions/2026-09-22-sealed-file-keychain-key.md).
- **AQ-12 Format changes** Credentials and keys are zod schemas; new fields are optional. Vault names are frozen: a rename strands data [seal](decisions/2026-09-22-sealed-file-keychain-key.md).
- **AQ-20 Partitioning** By owner: an STS session tag scopes each owner's SSM path [owners](decisions/2026-09-30-owners-tag-scoped-sessions.md). By app: its own Keychain item, path and env prefix [seal](decisions/2026-09-22-sealed-file-keychain-key.md).

## Outside

- **AQ-13 Outside services** AWS SSM, KMS, STS [truth](decisions/2026-09-22-shared-store-is-truth.md). A residential proxy vendor behind the read relay [relay](decisions/2026-11-11-read-relay-in-gate.md).
- **AQ-14 Caps** Each SSM version decrypts once per process (KMS bills past 20k a month) [truth](decisions/2026-09-22-shared-store-is-truth.md). Relay GB alert per day [relay](decisions/2026-11-11-read-relay-in-gate.md). A per-key `cap` field, not enforced here [keys](decisions/2026-10-19-api-keys-in-the-vault.md).
- **AQ-15 Secrets** The seal key and the gate key in the Keychain [seal](decisions/2026-09-22-sealed-file-keychain-key.md). Processes hold sentinels [gate](decisions/2026-11-08-key-gate-sentinels.md).
- **AQ-16 Human approval** A replace needs a person's yes at the surface; code that owns a name says `replace: true` [overwrite](decisions/2026-11-05-store-refuses-overwrite.md).

## Run and change

- **AQ-17 Release** npm publish on a version bump; apps pin it. A pre-push hook (`.githooks`, set by `prepare`) runs lint and types [keys](decisions/2026-10-19-api-keys-in-the-vault.md).
- **AQ-18 Settings** Store paths and prefixes are arguments from the app; the gate takes `--config <file>` [gate](decisions/2026-11-08-key-gate-sentinels.md).
- **AQ-19 Observability** The audit file (`verifyChain`) and canary alerts [audit](decisions/2026-09-22-hash-chained-audit-canaries.md). `relay-usage.jsonl` and `gate usage` [relay](decisions/2026-11-11-read-relay-in-gate.md). `projectionDiff` shows env drift [keys](decisions/2026-10-19-api-keys-in-the-vault.md).

## How it works

The mechanisms the cards name, explained step by step.

<!-- notes: made by record.mjs --write; do not edit -->

- [Sentinel swap: mitmproxy ends TLS on keyed hosts and replaces a stand-in with the real key](how-it-works/sentinel-swap.md): A process holds `wsk_…` in place of a key. Its proxy is the gate's mitmproxy listener for its role. On a keyed vendor host the addon finds the sentinel and puts the real key in; on any other host the request is an opaque tunnel.

<!-- /notes -->

## Timeline

<!-- timeline: made by record.mjs --write; do not edit -->

Every choice as problem → card: [TIMELINE.md](TIMELINE.md).

<!-- /timeline -->
