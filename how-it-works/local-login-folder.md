---
title: "Compare-and-swap on a folder: how many processes share the local login state without a lock"
covers: [src/login-file.ts, src/file-write.ts]
verified: 4dfe529
---
## In one line

Each state is a file with the next number; a change reads n and makes n+1 with `link`, which fails when the name is taken, so two processes never write over each other and no lock can go stale.

## The pattern

Compare-and-swap with numbered versions, as in the commit log of [Delta Lake](https://github.com/delta-io/delta/blob/master/PROTOCOL.md): the exclusive creation of the next number is the commit. It took the place of a lock file. A lock that a dead process left has to be taken over, and between the look at it and the takeover a second process can do the same: a test with 6 processes lost acknowledged edits that way.

## How it works here

`loginFile(path)`: `path` is a 0700 folder of sealed 0600 files named by 12 digits. The highest number is the state.

1. **Read.** List, open the highest n, list again. Still the highest: this is state n. Else again.
2. **Compute** the next state from it. It holds the ids of the last 200 writes too: the last id made this number, the one before it made n-1.
3. **Write** a temp file, sync it, `link` it to n+1. The name is taken: from step 1, after a random pause of up to 50 ms.
4. **Sync** the folder.
5. **Look back.** Read the newest state h. Its ids say which write made n+1. This one: the change is kept, and only now does the put return. Another: from step 1.
6. **Clean.** Remove numbers up to h-8, and temp files older than a day.

## Why nothing is lost

Real states are the ones made on the state before them. Two facts carry the rest: the highest number never falls, and a number is removed only when a real one at least 8 higher is there.

- **The name n+1 was never used.** The link is the only one to get it. The state is real, and everything after it was made from it, so h names this write.
- **The name was used and cleaned while this process slept.** The link works, but a real state at least 8 higher exists. Step 5 finds that one, and it names another write for n+1. The change starts over. Nobody reads the file at the old number: it is not the highest, and the next cleaning takes it.
- **A reader opens a number just as it is cleaned and used again.** The second listing in step 1 shows a higher one, so it reads again.
- **This process slept between steps 3 and 5.** h still names its write, up to 200 writes later. After that nobody can tell: the put throws, and its caller tries again.
- **Killed on any line.** Before the link there is only a temp file. After it the state is whole and on disk; the put did not return, and the edit may be there: the same as a lost answer.
- **A full disk.** The temp file goes away, the put throws, state n stands.

How many old states are kept does not matter to the argument: one is enough. 8 leave a slow reader its file and a person a way back.

## Edge cases

- **The highest state cannot be opened** (another key, damage): refused and reported, for reads and writes. The one before it is never used in its place: the edits since then would be gone without a word. A person moves the bad file away.
- **Somebody deletes the folder.** Then the waiting edits are gone; the logins come from S3 again.
- **A file system without hard links** (exFAT, some network shares): `link` throws, and so does the put.

The proof is `src/login-file.test.ts`: each sleep played on purpose, then 6 processes at one instant (`RACE_ROUNDS=4000`) and random `kill -9` (`KILL_MS=90000`).

## Used by

<!-- used-by: made by record.mjs --write; do not edit -->
- [One S3 object for all logins: conditional PUT, local write-ahead log](../decisions/2026-12-27-logins-one-s3-object.md)
- [Optimistic concurrency control: how a login edit reaches the S3 file](optimistic-concurrency-control.md) (note)
<!-- /used-by -->
