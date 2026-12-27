# One login file in S3

Owner's yes: 2026-12-27, "go and build it", then "delete the ssm key / backup as soon as you verified it". Follows WA-1894.

## Problem

A login is several SSM rows, and SSM has no "update only if unchanged". So a save can stop halfway, and two machines can write over each other. `src/synced.ts` is 800 lines of rules around those two facts. Three reviews each found another case. Four are still open:

1. An undo is missed when a wrapper (autobrowse `namedStore`) added a role to the login.
2. An undo of a username change can mix two accounts.
3. A put whose "waiting" mark could not be written, repeated, says ok, but the old password comes back.
4. Two machines that make new recovery codes end with a list that holds dead codes.

## Requirements

- Users can save a login change (one login or several at once) that lands whole or not at all.
- Users can read and change logins with no network; the change is sent later.
- Users can put back an older state of one login, or of the whole file.

## Non-functional requirements

| Row | Number | Measured or guessed | Source |
|---|---|---|---|
| Load | about 860 checks and 125 row writes a day on average; peaks 8,752 calls and 1,543 row writes a day | measured | CloudWatch AWS/Usage, SSM GetParameters and PutParameter, 2026-11-29 to 12-26 |
| Latency | unchanged check p50 72 ms, p95 79 ms; whole file p50 84 ms, p95 97 ms; a read never waits more than 3 s | measured; 3 s is the present limit | 25 S3 GETs each from the Mac, 2026-12-26 |
| Cost ceiling | $1 a month; about $0.10 expected, no custom KMS key ($1 a month) | measured counts, guessed file growth | AWS price list 2026-12-26 |
| Durability | no saved login lost: it is on local disk before a put returns | guessed (target) | owner |
| Recovery | one login: one command; whole file: one command, 30 days back | guessed (target) | owner |
| Growth | 846 logins, 20 KB compressed; about 60 KB with history. Look again at 5 MB compressed | measured, history guessed | the login file, 2026-12-26 |
| Writers | every autobrowse process on the Mac (CLI, explore servers, tasks); 3 tasks were live at once on 12-26 | measured | `ps` on 2026-12-26 |
| Readers | the same processes | measured | the same |
| Blast radius | S3 down or slow: reads answer from the local copy, writes wait in the local log; nothing else in autobrowse stops | guessed (target), proven by the stall test | this design |
| Alert | more than 100 saves in an hour (setting, 20 to 1,000); logins that wait for S3 show in `autobrowse doctor` | guessed (target) | owner, 12-27 |

Out of scope: API keys and env rows (they stay in SSM), other owners (none has logins today; the path and policy support them).

## Options

- **A. Patch the four cases on SSM.** Least change. A save can still stop halfway.
- **B. One S3 object per login.** A bad write hurts one login. A role move or a rename touches two objects and can stop halfway; S3 has no change across keys.
- **C. One S3 object with all logins** (picked by the owner). Every change is one conditional PUT. A bad write could hurt every login, so it needs a guard and old versions.
- **D. DynamoDB.** Conditional writes and transactions. A new substrate, with no gain at 846 logins and a few saves a minute.

No deltas: a 1 KB read costs 82 ms, the whole file 84 ms. No log in S3: one PUT is atomic already, and a log repeats a wrong save on every machine. The log is on the local disk, for changes not yet sent.

## Parts

### The document (serves Load, Latency, Recovery, Growth)

`gzip(JSON)`, one object: `logins/v1.json.gz` for the default owner, `owners/<owner>/logins/v1.json.gz` for another.

```ts
interface LoginDoc {
  format: 1;              // a client that sees a higher one reads, and refuses to write
  version: number;        // +1 on every save, a rollback too
  savedAt: string;        // for a person; no rule uses a clock
  savedBy: string;        // the machine
  logins: Record<string, { cred: object; edit: string }>;     // edit: id of the change that last touched it
  history: Record<string, { v: number; at: string | null; edit: string; cred: object | null }[]>; // oldest first, 100 a site; null: removed
  saves: string[];        // times of saves in the last hour, at most 1,001: what the alert counts
  alertedAt?: string;
}
```

Untouched logins and unknown keys pass through as raw JSON: an older client never drops a field it does not know.

### The bucket (Durability, Recovery, Cost)

`autobrowse-prod-logins-816069154717`, through autobrowse's Terraform: versioning on, old versions kept 30 days, public access blocked, SSE-KMS with the AWS-managed `aws/s3` key and bucket keys, TLS only. The Mac's permanent S3 key does not reach it. The owners role reaches `owners/<tag>/logins/*` only.

### The local file (Durability, Blast radius)

A 0700 folder. Each state is one sealed 0600 file with the next number, 12 digits; the highest is the state: `{ format, etag, doc, log, localOnly, writes }`.

- `doc`: the last S3 document seen. `etag`: its tag.
- `log`: changes not known to be in S3, in order. This is the write-ahead log. The login and the fact that it waits are one write, which closes case 3.
- `localOnly`: canaries. They never travel.

- `writes`: the ids of the last 200 writes, so a state says which write made which number.

A change reads n and links a synced temp file to n+1. `link` fails when the name is taken: read again. Then it syncs the folder and reads the newest state: when that one names another write for n+1, the number was cleaned and used again while this process slept, so it starts over. Only then does the put return. 8 old states stay. A newest state that cannot be opened is refused, never skipped. The argument: `how-it-works/local-login-folder.md`.

The first build had one file under `withFileLock`. Two processes that both took over a stale lock lost acknowledged edits (review, 12-27); a second look before the rename made the window smaller, not zero.

Its path is new (`<credentialsFile minus .json>.vault`), so a process on the old code cannot rewrite it and drop the log.

### A change

```ts
interface Edit {
  id: string;             // random, made once, before the first try
  at: string; by: string;
  sites: {
    site: string;
    account: string | null;                 // the username it was made on; null: there was no login
    on: string | null;                      // the edit that had last touched that login
    fields: Record<string, { was?: unknown; now?: unknown }>; // only what the caller changed
    remove?: true;
    base?: object;                          // the whole login it was made on, for a removal or another username
    after: object | null;                   // the whole login as its caller sees it
  }[];
  undo?: string;                            // the edit this one takes back
  withdrawn?: true;                         // given up (`take`, or undone while it clashed)
}
```

One edit can name several sites (a role move, a rename). All of it lands or none of it.

**Merge** of an edit onto a document, per field: the value there is `was`, set it. The value there is already `now`, nothing to do. Else it is a clash. Also a clash: the username there is not `account` (case 2); the login is gone, or exists where there was none. `passkeys`, `roles` and `details` merge item by item; one passkey with two `signCount` values takes the higher. `recoveryCodes` is one value: a new set replaces the old one, two new sets clash (case 4), and using up codes (a subset of `was`) merges as the removal of those codes.

Two clashes the first draft missed (found while building, 12-26):

- **Removal, another username.** They touch every field, so they land only on exactly the login they were made on (`base`). Else a removal deletes a password somebody just saved, and a rename puts one account's new field on another.
- **History full.** The history keeps 100 states a site, so an edit that waits long enough could land, lose its answer, and find its id gone. When the history is full and `on` is not in it either, nobody can tell: a clash. `on` is the login's last edit when the edit is made, not when the login was read. When a later edit of the same site in the same log is in the history, the earlier ones had their turn: they are done.

A clash keeps the edit in the log and is reported. Later edits of the same sites wait behind it; other sites go on. The reader on that machine sees the fields of the edit over the login as it is now. A person picks: `share({sites})` lands exactly that, `take({sites, overwrite})` drops the edit. (The first build showed and shared the whole `after`: a clash on one field then brought an old password back. `after` counts whole only for a removal, a new username with a password, or when the login there is gone, another account or unreadable. A new username alone is one field.)

`share` refuses an edit that is outdated, and the edit stays until `take` gives it up; then the change is made again. Outdated: it removes a login (a rename does) that changed since, or its whole `after` would have to count and it sets no password or `via` itself, so its password is one that it only read. The error says so (`LoginClash.outdated`), and the guard checks both again.

What loses goes to the history. An edit that is given up is marked `withdrawn` and still travels: its save adds two history entries (what it held, then the login that stands) and changes no login. Both calls act on the whole edit, also when only one of its sites is named.

### Save (a compare-and-swap loop)

1. In one change of the local folder: compute the edit against the current view, append it to the log, write. The put is now safe.
2. GET with `If-None-Match: etag`. An edit whose id is in the history already landed: drop it. This answers a lost reply.
3. Merge every waiting edit in order. Add a history entry per touched site. `version + 1`.
4. Guard (below). PUT with `If-Match: <the etag read>`.
5. 412 or 409: another save won. Go to 2 with jittered backoff, at most 8 tries or 10 s; then the edit waits and is reported.
6. In one local change: keep the document if its version is higher than the one held; drop the landed edits from the log.

No lock is held over the network. Two processes that send one edit are safe: the loser finds the id. A process killed at any line leaves the edit in the log or its id in the document.

A timeout is unknown, not failed (RS-5): the edit stays and step 2 settles it.

### Read

GET with `If-None-Match`, 3 s limit, one answer shared for 2 s across calls in a process, then the local copy. After a failed or slow check the process answers from the local copy for 30 s before it asks again (RS-14), so a list of 846 logins waits once, not 846 times; a save always asks. A login with waiting edits is the merge of both; on a clash the edit's fields win here. When no document was ever here and the check fails, `get` and `list` throw `NeverRead`: "no login" would be a guess. An answer that is missing (404), cannot be opened, or has a lower version than the one held is refused and reported; the local copy answers and nothing is written. Only `init` creates the object (`If-None-Match: *`).

### Guard, before every PUT (Blast radius)

Refuse, throw `GuardRefused`, keep the edit, when: a login not named by the edits differs from the document read; a login is gone that no edit removes; history shrank other than by the 100 cap; the version is not the read one + 1; a touched login does not parse, differs in a field that no edit names (a forced edit or a removal: from its whole login on), or is not the last state in its history; the packed bytes do not unpack to the same document.

### Undo and rollback (Recovery)

- `put` returns nothing (the interface stays). `change(edits)` answers a receipt: the edit id and each login before it. `undo(receipt)` takes back the fields that edit changed, found by its id in the history, each only while it still holds what the edit gave it; else `MovedOn` and nothing changes. (The first draft wanted the login's last edit to be that id. Then another machine's new role would block the way back from a refused password.) An undo of an edit that waits is one more edit; of one that clashes, it withdraws it.
- A put of a login exactly as it was read, after a put from that same read, is `undo` of that put. Roles that differ from the read but are the ones the login here has by now are a wrapper's, and do not count (case 1). Any other field that differs makes it a normal put: two processes that both say "this code is used" must not take back the password one of them saved (the random model found this, seed 28366).
- Several puts from one read: what they set counts as read. A field that is as it was read, in a put that changes something else, is only old: the newer value stays.
- A put of a login without the mark of a read (typed in, or through JSON) over one that is there: compared with the last put of this process on that site, so a sign-up that puts its login again with `madeAt` changes `madeAt` only. No such put, or a field would go back to a value the history holds, or get back an item of one, such as a used code (the model found both): `ReadFirst`, and nothing is kept. The same when that last put holds nothing new but another login is there by now ("ok" would say it was kept), and when the login it put is gone, renamed or removed elsewhere: it is never made again by itself. `put(site, cred, { replace: true })` means this whole login, over whatever is there.
- Rename: `change([{ site: to, cred }, { site: from, cred: null }])`. The removal is of `from` as `cred` was read, so a newer password there is a clash. When `from` is gone by then, the login as read still goes to `to`. A `remove(from)` after a put of that read on another site follows the same rule, also when `from` was read or put again (that can be another caller, or a store wrapper); a `remove` alone is of what is there now. What the removal is of is worked out when the call starts, from the copy its caller holds: a password that a put from the same read saved since is newer than that copy. Any other removal says it with `was` (`{ site, cred: null, was: login }`), as a merge of two logins does.
- Every put checks S3 first (GET with `If-None-Match`, shared for 2 s), also one from a read: an edit made on a copy of 100 saves ago would clash.
- `restore(site, v)`: a history entry as a normal edit.
- `fileVersions()` and `rollback(versionId)`: an old object's logins as a new save, version + 1. History is kept and gets an entry per login that changed. Shows which logins change first; writes only with `yes`. When the object is missing, unreadable or older, it is written over on the newest document known (the copy here, or the newest of the last 20 old versions that opens), so no save after the chosen version leaves the history.

### Alert

A save adds its time to `saves`. Above the limit, and not in the last hour already, the client that made the save calls `onBusy(count)`, also when it learns only later that the save landed; autobrowse shows a banner and sends its note. A bulk copy is one save. A client that dies between its save and the call gives no alert that hour; the next hour over the limit does. To close that takes a second save per alert to confirm it, not only a field, so it is left.

### Password change on a site (three steps)

The site cannot join our transaction, so the vault holds both passwords until one is proven. New field `tryingPassword`.

1. Save `tryingPassword: new`. `password` stays. No save, no click.
2. Change it on the site.
3. Sign in, in a clean browser. The one that works becomes `password`. New works: old becomes `previousPassword`. Old works and new is refused: `tryingPassword` goes (it stays in the history).

If step 3 cannot finish (a captcha, a person), both stay and the next real sign-in settles it: it types `tryingPassword` first, then `password`. Two tries, as today. Page words such as "incorrect" no longer put the old password back.

## API

`vaultCredentials(o)` in credvault, with the present store calls (`get`, `put`, `list`, `remove`, `share`, `take`) plus `change`, `undo`, `versions`, `version`, `restore`, `status`, `fileVersions`, `rollback`, `init`. Remote: `s3LoginRemote({ client, bucket, key })` and `memoryLoginRemote()` for tests, one small interface (`read`, `write`, `versions`, `readVersion`).

`syncedCredentials`, `pushCredentials`, `pullCredentials`, `ssmCredentialHistory` and their tests leave credvault in the same release. The migration uses its own reader.

## Failures by hand

| Failure | What happens |
|---|---|
| Killed after the log write | The edit is in the log; the next save or `creds push` sends it |
| Killed after the PUT, before step 6 | The next step 2 finds the id in the history and drops it |
| The same put runs twice | The second changes nothing, or is the same value |
| S3 down for an hour | Reads local, writes wait, `doctor` counts them |
| S3 answers in 30 s | Reads go local at 3 s; a save gives up at 10 s and waits |
| AWS session expired | As S3 down; the message names the login command |
| Two machines, one login, different fields | Both land |
| Two machines, one field | Second is a clash; both kept; a person picks |
| Two machines give one role to two different logins | Both land: the merge looks at one login. autobrowse then refuses a put of either login until `creds role` picks one |
| A Mac wakes after a week with waiting edits | Merged onto today's document, or a clash. Never an old password over a new one, because `was` does not match |
| A clock jumps | Nothing: no rule uses a clock but the alert's hour |
| The object is deleted | Refused, reported; `rollback` brings a version back |
| A bug drops logins | The guard refuses. If the guard has the bug too: `rollback` |
| The newest local state is corrupt | Reported, never overwritten or skipped; moved aside by a person, the state before it is used, and the document comes from S3 again. Edits that only the corrupt one held are lost |
| The disk is full | The put throws, the temp file goes, the state stands |
| The Keychain does not answer | An error. Only "not found" makes a new key: a second key would lose every file of the first |
| `trustKeychainKey` dies, or its add fails | The key was first put in a spare item (`<service>.spare`) and read back; `keychainKey` uses that one, and the next run ends the move |

## Stall test

Planned, before cutover:

1. Steady state: `creds list` and one `get` answer within 3.5 s with the right login.
2. Hang the S3 endpoint (accept, never answer) for 60 s while 6 processes read and write. Reads hold the limit, writes return within 12 s, `doctor` counts them.
3. Bring it back. Every write is in the document once.
4. `kill -9` random writers for 10 minutes against a fake S3 that also drops replies. No lost or doubled edit.

## Rollout

1. credvault release, reviewed by a fresh adversarial reader, plus the random model.
2. Terraform: the bucket and the owners policy.
3. autobrowse on the new store (`CREDENTIALS_SHARED=s3`). `ssm` leaves the setting.
4. No old process alive. Send what waits. Build the document from SSM: each login, each kept history version. `init`.
5. Verify: all logins equal field by field between SSM, the old local file and the S3 document as read by the released code; history counts equal; a write, an undo and a rollback on a test login work on live S3.
6. Archive: all login rows with every SSM version of each, one object in the same bucket. Old versions of rows are not in the login history, and an SSM delete takes them all.
7. Delete the SSM login rows, `history/*` and the removed login rows. API keys and env rows stay. Check that no login row is left and that every other row is unchanged.

Way back: before step 7, set `CREDENTIALS_SHARED` back and pin the old release. After it, the document and the archive.
