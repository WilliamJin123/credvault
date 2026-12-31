#!/usr/bin/env python3
# Devboard page "Architecture/Credvault/Tables": states, functions, settings, failures, code, weak spots, answers. Look things up here
# redraw: ~/.agents/skills/excalidraw-skill/scripts/redraw.sh designs/book/tables.py "Architecture/Credvault/Tables"
import sys
from pathlib import Path
sys.path.insert(0, str(Path.home() / '.agents/skills/excalidraw-skill/scripts'))
from board import choices, done, head, table, top

here = 'Architecture/Credvault/Tables'
top(here, 'credvault: tables', 'To look things up. The pictures are on the other pages.')

Y = 150
head(Y, 'States')
a = table(0, Y + 70, [230, 260, 620], [
 ('waits', 'landed', 'a save put it in S3'),
 ('waits', 'clash', 'S3 has another value in the same field'),
 ('clash', 'landed', 'share({ sites }): mine wins, but not an old removal'),
 ('clash', 'withdrawn', 'take({ sites, overwrite }): theirs wins'),
 ('withdrawn', 'gone', 'both states are kept in the history')], ('a login edit', 'becomes', 'when'))
b = table(1340, Y + 70, [230, 260, 620], [
 ('live', 'spent', 'no credit. Live again at its date, if it has one'),
 ('live, spent', 'revoked', 'for good. Its purposes and names are free'),
 ('only here', 'shared', 'an env value: the write to SSM worked, now or later'),
 ('only here', 'only here', 'SSM has another value: a person says "replace"')], ('a key, a value', 'becomes', 'when'))

Y = max(a, b) + 60
head(Y, 'Functions, and files')
a = table(0, Y + 70, [530, 680], [
 ('get, list, put, remove', 'one login'),
 ('change(edits), undo(receipt)', 'several logins, all or none. And back'),
 ('share, take, status', 'send what waits, settle a clash, see what waits'),
 ('versions, restore', 'an older state of one login'),
 ('fileVersions, rollback', 'an older login file. Needs yes: true'),
 ('ssmEnvStore, syncedEnvStore', 'values in SSM. And in SSM and here'),
 ('envKeys, keysFor, applyProjection', 'keys, the live ones, their names in env files'),
 ('fileAudit, verifyChain, canaryStore', 'record a use, check the file, trap logins'),
 ('credvault gate --config <file>', 'the key gate. Also a door to a paid proxy, its login hidden'),
 ('credvault gate usage', 'how many GB that proxy sent')], ('function', 'what it does'))
b = table(1340, Y + 70, [430, 780], [
 ('vault.ts', 'The login store. Calls the next three'),
 ('login-doc.ts', 'Merge, land, guard. No disk, no network'),
 ('login-file.ts', 'The numbered files on this Mac'),
 ('login-remote.ts', 'The object in S3'),
 ('env-store.ts, keys.ts', 'Values in SSM, and API keys on top'),
 ('gate/plan.ts, gate/run.ts', 'Who may use which key. Start the proxy'),
 ('../gate/addon.py', 'The swap, inside mitmproxy'),
 ('audit.ts, chain.ts, canary.ts', 'The record, its hashes, the traps'),
 ('cipher.ts, file-write.ts', 'Seal and Keychain. Safe writes and locks')], ('file, in src/', 'what it holds'))

Y = max(a, b) + 60
head(Y, 'Settings', 'Fixed in the code. Only the alert for saves can be set.')
a = table(0, Y + 100, [430, 200, 600], [
 ('a read waits for S3', '3 s', 'Then the copy here answers'),
 ('no S3 check after a failed one', '30 s', 'Reads do not wait again and again'),
 ('one check serves all reads', '2 s', ''),
 ('one save', '10 s', 'All tries together'),
 ('tries, and the pause', '8, 0.1 to 2 s', 'Doubles, with a random part'),
 ('states of a login', '100', 'And the id of the edit that made each'),
 ('local states', '8 files', 'Each one is whole')], ('login', 'now', 'what it does'))
b = table(1340, Y + 100, [430, 200, 600], [
 ('file lock: wait, stale', '20 s, 10 s', 'For the audit and the small files'),
 ('SSM is too busy: tries', '9', 'From 0.2 s, doubled: 51 s in all'),
 ('one SSM listing serves', '5 s', 'Calls that come one after another'),
 ('largest body the gate reads', '1 MB', 'No key goes in there. A wrong stand-in: 403'),
 ('alert for saves', '100 in 1 h', 'A loop shows here first'),
 ('gate start', '30 s', 'For its certificate, and for each port')], ('value, gate, audit', 'now', 'what it does'))

Y = max(a, b) + 60
head(Y, 'When something fails')
a = table(0, Y + 70, [480, 740], [
 ('S3 is down: a read', 'The copy here, after 3 s at most'),
 ('S3 is down: a save', 'It waits in the log, and put does not fail'),
 ('S3 is down on a new machine', 'NeverRead. Not "there is no login"'),
 ('The object in S3 is deleted', 'Reads work, saves stop. rollback writes it again'),
 ('Eight PUTs lose the race', 'The change waits for the next save')], ('what', 'then'))
b = table(1340, Y + 70, [480, 740], [
 ('The newest local file is damaged', 'An error that names it. Nothing is skipped'),
 ('The Keychain is locked', 'An error. Never a new key'),
 ('SSM refuses a value', 'It waits here, with its "replace", and the call fails'),
 ('mitmproxy dies, or the gate', 'The other one ends within 1 s. launchd starts them again'),
 ('The audit cannot be written', 'Library: an error. Gate: 3 tries, then it stops')], ('what', 'then'))

Y = max(a, b) + 60
head(Y, 'More choices')
a = choices(Y + 70, [
 ('What is the truth for an API key?', 'one row per key. The env names are made from it', 'owner, purpose, status and history', 'somebody must run the step that makes the names', ['only env names: no owner, no history', 'a gateway that holds all keys: only for LLMs'], 'two processes often add keys at once: the purpose check is not atomic (my view)'),
 ('How are the logins on this disk sealed?', 'AES-256-GCM, with the key in the Keychain', 'works offline. A program that reads files gets noise', 'only on a Mac', ['every login in the Keychain: slow, one item per field', 'a password manager: a session to unlock, a call per read'], 'a machine that is not a Mac must write logins (my view)'),
 ('How are owners kept apart?', 'one AWS role, and a tag on the session', 'a new owner needs no new role', 'the limit is in the AWS policy, not in this code', 'a role for each owner: work for each one', 'one owner must not see the names of another (my view)'),
 ('One vendor, several keys. Which ones are on the list to use?', 'all keys of that vendor, but not one that a program reads by its own env name. A purpose puts it on the list, and first for that job', 'no extra field', 'the rule is hidden: add a purpose, and the key joins', ['a field "do not share": one more field to forget', 'a second copy of the key for sharing: two copies drift'])])

Y = a
head(Y, 'Weak today', 'What I would work on next.')
table(0, Y + 100, [620, 1300], [
 ('The real keys are in env files', 'Plain text on this disk. Weaver runs in a sandbox that closes them. Every other program of mine can read them'),
 ('The sandbox names what is closed', 'A secret in a new folder is open to Weaver until I add it. To name what is open instead is safer, and more work'),
 ('Nothing sends the log by itself', 'S3 is back, and a change still waits until the next save. A timer would do it'),
 ('A value from another machine', 'The copy here wins on each read, so a token renewed elsewhere is not seen while an old one is here'),
 ('One .env, two writers', 'That file has no lock. The later writer can drop the line of the other'),
 ('The last hash stays on this Mac', 'Lines cut off the end do not show. One hash a day in S3 would show it')], ('what', 'why it matters'))

done()
