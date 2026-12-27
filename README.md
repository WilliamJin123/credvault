# credvault

Keep the credentials an automation signs in with. Sealed at rest, shared through AWS SSM, every use audited, expiries watched.

No browser, no UI. The tool that signs in (a browser agent, a worker) reads from it. The tool that mints tokens writes to it.

```sh
npm install credvault
```

Why it is built this way: `ARCHITECTURE.md` (one card per hard-to-change choice in `decisions/`). A new hard-to-change choice gets a card in the same commit (skill `canon:architecture-record`); `git push` names stale cards.

## What is in it

| Piece | What it does |
| --- | --- |
| `fileCredentials(path, cipher)` | Logins by site name (`github`, `google@ops`). A 0600 JSON file, sealed with AES-256-GCM. |
| `roles` on a credential | What the account is for on its site (`main`, `alt`), `ROLE_NAME` words. Travels with the login like any field; which role names which account is the app's rule. |
| `details` on a credential | Fixed facts a site asks for besides the login (`memberNumber`, `deliveryPostal`, `warehouse`), by camelCase name (`DETAIL_NAME`). Sealed, pushed, kept in history and pulled like any field. A login field's name (`RESERVED_DETAILS`) is refused. |
| `keychainKey({ service })` | The seal key, kept in the macOS Keychain. Made on first use. |
| `envCredentials(env, { prefix })` | The same logins read from env, for containers. Read-only. |
| `pushCredentials` / `pullCredentials` | Move logins between a laptop and the shared store: every field, passkeys and recovery codes as JSON. Canaries stay put. On a machine that uses `syncedCredentials`, use its `share` and `take`: they know what waits. |
| `syncedCredentials` | The shared store is the truth, the local file the offline copy. A read checks the versions of that site's rows (by name, no value read) and reads the values only when they moved; pass `versions: versionsFile(path)` so other processes on the machine trust the copy too. A read of a slow or dead store answers the local copy after 3 s. Pass `waiting: waitingFile(path)` too: every write is marked there (its fields, and the shared version it went onto) until the shared store was read back and holds it; no read replaces a marked login, and the next write that gets through sends it. A put is only the fields you changed in the login you read (`{ ...login, password }`): an old copy cannot bring its old password back, and two machines that change different fields, or different items of one list, both land. Putting the login back as you read it undoes your own put, no more. Pass `put` the object you read or a spread of it: a parsed or cloned copy is taken whole. When another machine changed the same field, nothing is sent and `SharedMoved` is reported; `share({ sites })` makes this machine's copy win, `take({ sites, overwrite: true })` the shared one, and the history keeps the other. `share()` sends all that waits. Read a login before you change it: a put of a site never read here counts as a change of every field. Give the SSM client a request timeout (the SDK has none): a dead network otherwise holds a put. Give `waitingFile` its own path, not the one of an `unsharedFile`. |
| `ssmCredentialHistory(ssm, "/app/config/history")` | Every state a credential has had, one SSM parameter per site, a version per change (SSM keeps 100). Pass it as `history` to a push or `syncedCredentials`: a push keeps what the store held, then what it writes. It never deletes. `versions` names the fields that changed, never values. |
| `ssmEnvStore(ssm, "/app/config")` | Named values (API keys, tokens), one SSM SecureString each. Each value is decrypted once per version per process (every read is a KMS request, billed past 20k a month). |
| `envFileStore("~/.myapp/.env")` | The same, in a local 0600 `.env`. Expiry is a comment above the line. |
| `syncedEnvStore(local, shared)` | A machine's `.env` in front of the shared store: every put lands in both (local first, so a mint is never lost; a refused shared write still throws), reads prefer the local copy. A token minted on a laptop is on every machine. A refused shared write is remembered (`unshared`, `unsharedFile(path)`: names only), and the next put or `share()` sends it. |
| `put(name, value, { expiresAt })` + `expiring(list, ms)` | Record when a token stops working. List what lapses soon, without decrypting anything. |
| `put(name, value, { replace })`, `WouldReplace` | A put on a name that holds another value writes nothing and throws `WouldReplace` (the name, the held value's length, where; never a value). `replace: true` is the confirmation: code that owns the name sets it, a surface sets it after a person said yes. The same value again is no replace. `remove` on SSM copies the last value to `removed/NAME` first: SSM's delete takes every version. |
| `fileAudit(path)` | Where each secret went, one hash-chained line per use. `verifyChain` finds any edit. |
| `canaryStore(store)` | Reading a tripwire credential records it, tells a person, and throws. |
| `totp(seed)` | The current code from a TOTP seed. `findTotpSecret(pageText)` finds the seed on an enrollment page. |
| `newPassword()` | 24 characters, every class, no look-alikes. |
| `ownerCredentials({ roleArn, owner, region })` | One app, many owners: an AWS session tagged `owner=<owner>` from one shared role, renewed before it ends. `ownerSsmClient` wraps it; `ownerPath("/myapp", "acme")` = `/myapp/owners/acme`. |
| `apiKeySchema`, `ApiKey` | An API key as a credential: vendor (`site`), label (`account`), `owner`, `secret`, `purposes`, `status` (`live`, `spent` until a date, `revoked`), `via`, `vendorId`, `cap`, `previous`. The address is `site@account` (`keyAddress`, `parseKeyAddress`). No use count is stored: the audit has it. |
| `env` on a key | Env names a key fills besides its vendor's ring names (`env: ["CLOUDFLARE_API_TOKEN"]`). The projection writes them. One env name, one key per owner. A key with env names and no purpose is in no ring (`inRing`): it fills its own names only, so scoped tokens of one vendor are not a pool. A purpose puts it back. A new secret at a held address is refused unless `previous` names the old id: a second key takes its own label. |
| `keyId(secret)`, `keyInfo(key)`, `liveAt(key, now)` | `keyId` is 12 hex characters of the secret's sha256: it names a key in a log. `keyInfo` is a key without its secret, with `address` and `id`; every listing returns that. `liveAt` is true for `live`, and for `spent` once `spentUntil` has passed. |
| `envKeys(store)`, `memoryKeys(init?)` | Keys in an `EnvStore`, one row per key (the key as JSON, named `keyRowName(address)`: `exa@env-1` is `EXA__ENV_1`). Point the store at its own SSM path: SSM keeps 100 versions of each row, which is the key's history. `put` refuses a purpose another unrevoked key of the same vendor and owner holds. `list` has no secrets. |
| `movePurposes(store, address, purposes)` | Gives a key purposes and takes them off the other keys of the same vendor and owner, in one call. The explicit move that `put` asks for. |
| `keysFor(store, { owner, vendor, purpose?, now? })` | The ring: the live keys of a vendor for an owner (`inRing`). The key with the purpose first, then the `default` key, then the rest by `madeAt` (ties by account, `env-2` before `env-10`). Each key once. |
| `projectKeys(keys)`, `applyProjection(store, keys)`, `projectionDiff(store, keys)` | The env view of the keys, one way. Per vendor: `<BASE>_API_KEY` from the `default` key, `<BASE>_API_KEY_1..n` from the rest in ring order, `NUM_<BASE>` = n. `applyProjection` writes only names that differ and removes stale ones. `projectionDiff` lists what would change as ids, never values: empty means env equals the vault. `parseVendorKeyName` and `isProjectedName` tell a projected name from any other. |
| `keyUses(uses)` | From the audit: per key id, the count of allowed uses and the time of the last. A key use is a `SecretUse` with `keyId`, `owner` and `reason` set. |
| `keysFromEnv(entries, { owner, madeAt })` | The migration piece. Each `<BASE>_API_KEY` is account `env-0` with purpose `default`, each `<BASE>_API_KEY_<n>` is `env-<n>`. A name above `NUM_<BASE>`, or a second name with the same value, is skipped and listed with its reason. Pure. |
| `scripts/secrets.mjs` | The env file tool for agents on this Mac, no dependencies, not in the package. `keys <file\|/ssm/name>` lists names and lengths. `run <source> -- '<cmd>'` runs a command with the values in its env and masks them in its output. `set KEY=VAR KEY==text -KEY !KEY`, inside `run <env file>`, edits that file (`-KEY` keeps a dated comment, `!KEY` deletes the line). The Bash hook `~/.claude/hooks/no-secret-print.py` sends raw reads here. Moved from `wren/scripts` 2026-12-21. |
| `credvault gate --config <file>`, `gate(config)` | The key gate. Each role's processes hold sentinels (`wsk_…`, `sentinel(gateKey, role, name)`, stable) in `<dir>/<role>.env`, never keys. mitmproxy (pinned; out through the role's egress proxy, or straight out to public addresses only when the role has no `upstream`) ends TLS only on keyed vendor hosts (`VENDOR_HOSTS`, or `hosts` in the config) and swaps a sentinel in a header, the query or the body for the real key. A sentinel on another role or host: 403 and an alert. Every swap and refusal is a `fileAudit` line with the `keyId`. Clients trust `<dir>/ca.pem` (`NODE_EXTRA_CA_CERTS`) or `<dir>/ca-bundle.pem` (`SSL_CERT_FILE`). With `relay` in the config, a loopback read relay (`relay.ts`) sends a locked role's signed-out reads through a vendor proxy whose login (`relay.key`, a source name) stays in the gate: the client's proxy user is a session that keeps one sticky vendor port. Each tunnel's bytes go to `<dir>/relay-usage.jsonl`; the gate log gets an `ALERT read relay` line each time a UTC day passes another `relay.alertGb` (default 0.5); `credvault gate usage --config <file> [--days N]` prints spend by day and site at `relay.pricePerGb` (default 1). Design: `designs/2026-11-08-gate.md`. |

## Example

```ts
import { SSMClient } from "@aws-sdk/client-ssm";
import { aesGcmCipher, expiring, fileCredentials, keychainKey, ssmEnvStore, totp } from "credvault";

const logins = fileCredentials("~/.myapp/credentials.json", aesGcmCipher(keychainKey({ service: "myapp" })));
const github = await logins.get("github");
const code = github?.totpSecret ? totp(github.totpSecret) : null;

const keys = ssmEnvStore(new SSMClient({}), "/myapp/config");
await keys.put("NPM_TOKEN", token, { expiresAt: "2026-12-21T00:00:00Z" });
const soon = expiring(await keys.list(), 14 * 86_400_000);
```

## Owners

One role serves every owner. Its policy names the session tag, so a session
reaches only its owner's path, and a session without the tag reaches nothing:

```json
{
  "Effect": "Allow",
  "Action": ["ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath", "ssm:PutParameter", "ssm:DeleteParameter"],
  "Resource": [
    "arn:aws:ssm:*:*:parameter/myapp/owners/${aws:PrincipalTag/owner}",
    "arn:aws:ssm:*:*:parameter/myapp/owners/${aws:PrincipalTag/owner}/*"
  ]
}
```

Its trust policy allows `sts:AssumeRole` and `sts:TagSession`, with the
`owner` tag required. Add `kms:Decrypt`/`Encrypt` on the SSM key, and
`ssm:DescribeParameters` on `*` (it cannot be scoped: names show, values
never). `ownerSsmClient({ roleArn, owner: "acme", region })` then hands
`ssmEnvStore(ssm, ownerPath("/myapp", "acme") + "/config")` a client that
cannot read another owner.

## Rules it keeps

- Values never go into argv, logs or error messages. `list` returns names only.
- A sealed file opened without its key fails loudly. It never fails as a parse error.
- A wrong write is undone from history. A push that cannot keep the old state writes nothing.
- Each app has its own Keychain item, SSM path and env prefix, so two apps never share a secret by accident. Each owner of an app has its own path and an AWS session that reaches only it.

PolyForm Strict 1.0.0: noncommercial use only; no changes, no redistribution. A commercial license: wrenautomation.com. See LICENSE.md and CONTRIBUTING.md.
