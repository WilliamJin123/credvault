# credvault

Keep the credentials an automation signs in with. Sealed at rest, shared through one S3 file (logins) and AWS SSM (API keys, env values), every use audited, expiries watched.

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
| `details` on a credential | Fixed facts a site asks for besides the login (`memberNumber`, `deliveryPostal`, `warehouse`), by camelCase name (`DETAIL_NAME`). Sealed, shared and kept in history like any field. A login field's name (`RESERVED_DETAILS`) is refused. |
| `keychainKey({ service })` | The seal key, kept in the macOS Keychain. Made on first use. |
| `envCredentials(env, { prefix })` | The same logins read from env, for containers. Read-only. |
| `vaultCredentials({ file, cipher, remote })` | Every login in one file in S3, with a sealed copy and a write-ahead log here. A put is safe on this disk before it returns, then a conditional PUT lands it (`If-Match`); S3 down or slow: reads answer from the copy after 3 s, writes wait. `file` is a folder. A put is only the fields you changed in the login you read (`{ ...login, password }`), so an old copy brings no old password back. A login you did not read is not put over one that is there: `ReadFirst`, unless `put(site, login, { replace: true })`. Your own last put of the site counts as read, while its login is still there. `change(edits)` lands several logins whole or not at all; rename with it. The same field changed on two machines is a `LoginClash`: both stay until `share({ sites })` (the fields this machine changed win) or `take({ sites, overwrite: true })` (the other's); the history keeps the one that lost. Steps: `how-it-works/optimistic-concurrency-control.md`. |
| … undo, history, rollback | Putting a login back as you read it undoes your own put; `undo(receipt)` undoes a `change`. Both refuse (`MovedOn`) when what they would take back changed again. `versions(site)`, `restore(site, v)`: 100 states a login, field names only. `fileVersions()`, `rollback(id, { yes })`: the whole file from an old S3 version, as a new save. |
| … `status()`, `onSharedError`, `onBusy` | What waits for S3 (names, time, clash or not). Every failed check or save, clash and late undo. More than `busyAbove` (100) saves in an hour. No value in any of them. `get` and `list` throw `NeverRead` when this machine never had the logins and S3 does not answer. |
| `s3LoginRemote({ client, bucket, key })` | The file in S3. `client` can be a function, called at the first request. The bucket needs versioning, and `s3:ListBucket` (without it a missing file reads as 403). `memoryLoginRemote()` is the same for tests. Only `init()` creates the file: from the copy on this machine, history and all, or from the logins you give, which must name every one held here. |
| `ssmEnvStore(ssm, "/app/config")` | Named values (API keys, tokens), one SSM SecureString each. Each value is decrypted once per version per process (every read is a KMS request, billed past 20k a month). |
| `envFileStore("~/.myapp/.env")` | The same, in a local 0600 `.env`. Expiry is a comment above the line. |
| `syncedEnvStore(local, shared)` | A machine's `.env` in front of the shared store: every put lands in both (local first, so a mint is never lost; a refused shared write still throws), reads prefer the local copy. A token minted on a laptop is on every machine. A refused shared write is remembered (`unshared`, `unsharedFile(path)`: names, and for a `replace` the version and time it was said at; never values), and the next put or `share()` sends it. It never replaces another value there without `replace`, nor one that is newer than that word: `share()` then throws `WouldReplace`. |
| `put(name, value, { expiresAt })` + `expiring(list, ms)` | Record when a token stops working. List what lapses soon, without decrypting anything. |
| `put(name, value, { replace })`, `WouldReplace` | A put on a name that holds another value writes nothing and throws `WouldReplace` (the name, the held value's length, where; never a value). `replace: true` is the confirmation: code that owns the name sets it, a surface sets it after a person said yes. The same value again is no replace. `remove` on SSM copies the last value to `removed/NAME` first: SSM's delete takes every version. |
| `fileAudit(path)` | Where each secret went, one hash-chained line per use; several processes may write one file. `verifyChain` finds an edit, a dropped or a moved line, counts the breaks and says from which row the chain holds. It does not see lines cut off the end, or a whole chain made again. |
| `canaryStore(store)` | Reading a tripwire credential records it, tells a person (also when the audit line cannot be written), and throws. |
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
| `scripts/secrets.mjs` | The env file tool for agents on this Mac, no dependencies, not in the package. `keys <file\|/ssm/name>` lists names and lengths. `run <source> -- '<cmd>'` runs a command with the values in its env and masks them in its output. `set KEY=VAR KEY==text -KEY !KEY`, inside `run <env file>`, edits that file (`-KEY` keeps a dated comment, `!KEY` deletes the line). The hook `scripts/no-secret-print.py` (linked from `~/.claude/hooks/`) sends raw reads here. Moved from `wren/scripts` 2026-12-21. |
| `scripts/no-secret-print.py` | The Claude Code and pi hook that keeps secrets out of transcripts. It works out what a command would print (it reads the env file and runs the pipe's plain filters on it) and blocks only when a secret value is in there, or when it cannot tell. Naming, listing, copying and loading an env file pass. A program that loads the file and prints a key itself is not caught: use `secrets.mjs run`. Test: `python3 scripts/no-secret-print.test.py`. |
| `credvault gate --config <file>`, `gate(config)` | The key gate. Each role's processes hold sentinels (`wsk_…`, `sentinel(gateKey, role, name)`, stable) in `<dir>/<role>.env`, never keys. mitmproxy (pinned; out through the role's egress proxy, or straight out to public addresses only when the role has no `upstream`) ends TLS only on keyed vendor hosts (`VENDOR_HOSTS`, or `hosts` in the config) and swaps a sentinel for the real key only where that vendor takes its key: a header such as `authorization` or `x-api-key`, or a query field (`VENDOR_PLACES`). A key with its own `hosts` entry: the `authorization`, `x-api-key` and `api-key` headers, unless `places` in the config names others (`{"MY_KEY": ["x-auth", "?token"]}`; `?` is a query field). A sentinel anywhere else, a body too, goes out as it is. A sentinel on another role or host: 403 and an alert; so is one that nobody made, in a header or the query (in a body it is only text). Every swap and refusal is a `fileAudit` line with the `keyId`. When the gate process is gone, mitmproxy refuses every request and ends. Clients trust `<dir>/ca.pem` (`NODE_EXTRA_CA_CERTS`) or `<dir>/ca-bundle.pem` (`SSL_CERT_FILE`). With `relay` in the config, a loopback read relay (`relay.ts`) sends a locked role's signed-out reads through a vendor proxy whose login (`relay.key`, a source name) stays in the gate: the client's proxy user is a session that keeps one sticky vendor port. Each tunnel's bytes go to `<dir>/relay-usage.jsonl`; the gate log gets an `ALERT read relay` line each time a UTC day passes another `relay.alertGb` (default 0.5); `credvault gate usage --config <file> [--days N]` prints spend by day and site at `relay.pricePerGb` (default 1). Design: `designs/2026-11-08-gate.md`. |

## Example

```ts
import { SSMClient } from "@aws-sdk/client-ssm";
import {
  aesGcmCipher,
  expiring,
  keychainKey,
  s3LoginRemote,
  ssmEnvStore,
  totp,
  vaultCredentials,
} from "credvault";

const logins = vaultCredentials({
  file: "~/.myapp/logins.vault",
  cipher: aesGcmCipher(keychainKey({ service: "myapp" })),
  remote: s3LoginRemote({
    client: async () => new (await import("@aws-sdk/client-s3")).S3Client({}),
    bucket: "myapp-logins",
    key: "logins/v1.json.gz",
  }),
});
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
- A wrong write is undone from history: each save of a login adds its new state, in the same write. A save that would harm a login it does not name is refused (`GuardRefused`).
- Each app has its own Keychain item, bucket, SSM path and env prefix, so two apps never share a secret by accident. Each owner of an app has its own path and an AWS session that reaches only it.

PolyForm Strict 1.0.0: noncommercial use only; no changes, no redistribution. A commercial license: wrenautomation.com. See LICENSE.md and CONTRIBUTING.md.
