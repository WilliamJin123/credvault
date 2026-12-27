---
title: "Optimistic concurrency control: how a login edit reaches the S3 file"
covers: [src/vault.ts, src/login-doc.ts, src/login-file.ts]
verified: 1d83841
---
## In one line

An edit is written to a log on this disk, then merged into the newest document and sent with `If-Match`; a save that lost the race reads again and merges again.

## The pattern

Optimistic concurrency control (compare-and-swap): read a version, compute, write only if that version is still there, else start over. No lock is held over the network, so a dead process blocks nobody. With it, a write-ahead log: the change is durable here before it is tried there. Reference: [S3 conditional writes](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html).

## How it works here

1. **Read.** `get` (`vault.ts`) checks S3 with `If-None-Match`: at most `READ_MS` = 3 s, one answer for `SHARE_MS` = 2 s, no question for `QUIET_MS` = 30 s after a failed check. The login carries what was read, under a symbol.
2. **Edit.** `put` compares the login with what was read. The edit holds only the changed fields, each with the value it was (`was`) and the new one (`now`), and a random id made once. A login with no mark of a read is compared with the last put of this process on that site; else, or when a field would go back to a value it once had, or that last put is no longer what is there and brings nothing new, `ReadFirst`, unless `{ replace: true }`.
3. **Log.** `loginFile().change` appends it, by [a compare-and-swap on a local folder](local-login-folder.md). From here the edit is safe.
4. **Newest.** `save` reads the document again. One that is missing, unreadable or older than the copy here is refused.
5. **Land.** `land` (`login-doc.ts`) takes the waiting edits in order. An id already in the history landed before: forget it. Else each field must still hold `was`. All sites of an edit land, or none.
6. **Guard.** `guard` compares the two documents: only named logins differ, and in them only the fields that the edits name; each is the last state in its history; the history only grew; the bytes unpack to the same.
7. **PUT** with `If-Match`. On 412 or 409, a pause of 100 ms to 2 s with jitter, then step 4: at most `TRIES` = 8, `SAVE_MS` = 10 s in all.
8. **Settle.** In one local change: keep the newer document, drop the landed edits from the log.

## Edge cases

- **The answer to the PUT is lost.** Unknown, not failed: the edit stays in the log, and the next step 5 finds its id.
- **Killed on any line.** The edit is in the log, or its id is in the history. The next save of any process here sends the log.
- **The history is full** (`HISTORY_CAP` = 100) and the state the edit was made on has left it: nobody can tell if the edit landed, so it is a clash. Unless a later edit of that site in the same log is in the history: they land in order, so this one had its turn.
- **A clash.** The edit stays in the log and blocks later edits of its own sites only. This machine sees the fields of the edit over the login as it is now, and `share` lands just that, so a newer password of another machine stays. The whole login of the edit counts only when it removes the login or sets another username and password. `share` refuses an edit that would remove a login changed since, or bring back a password it only read; `take`, then make the change again. `share({ sites })` or `take({ sites, overwrite: true })` ends it.
- **A put of the login as it was read**, after a put from that read, is an undo: `takenBack` lays the older fields back only where the edit's own values still stand; else `MovedOn`. Roles that a wrapper added do not count as a difference.
- **Recovery codes.** One value: two new sets clash, used codes are taken out of whatever set is there. Roles, passkeys and details merge item by item.
- **A rename with a login read before it changed.** The removal is of the login as it was read (`base`), so it is a clash. The same for `put` on the new site, then `remove` of the old one: every copy this process moved must match what is there. `change([{ site, cred: null, was: login }])` says it for any removal. A `remove` alone is of what is there now.
- **A passkey used on two machines.** The higher `signCount` counts.
- **Never read here, and S3 gives nothing.** `NeverRead`, not an empty list.
- **Two processes send one log.** The second finds the ids.
- **The file is damaged or gone in S3.** No put makes it again; `rollback` does.
- **One role given to two logins on two machines.** Both land: the merge looks at one login at a time.

The proof is a random model, `src/vault.model.test.ts`: machines, processes, lost answers, kills, logins read long ago, and copies without a mark. `MODEL_SEEDS=2000` runs it long.

## Used by

<!-- used-by: made by record.mjs --write; do not edit -->
- [One S3 object for all logins: conditional PUT, local write-ahead log](../decisions/2026-12-27-logins-one-s3-object.md)
<!-- /used-by -->
