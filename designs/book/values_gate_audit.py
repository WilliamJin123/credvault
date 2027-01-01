#!/usr/bin/env python3
# Devboard page "Architecture/Credvault/Values, the key gate, the audit": a value written twice, a key used by a program that cannot read it, and a record that shows an edit
# redraw: ~/.agents/skills/excalidraw-skill/scripts/redraw.sh designs/book/values_gate_audit.py "Architecture/Credvault/Values, the key gate, the audit"
import sys
from pathlib import Path
sys.path.insert(0, str(Path.home() / '.agents/skills/excalidraw-skill/scripts'))
from board import arrow, box, choice, done, dot, edges, entity, head, mark, patterns, table, text, top

here = 'Architecture/Credvault/Values, the key gate, the audit'
top(here, 'credvault: values, the key gate, the audit', 'Three smaller parts. Each one has a trap: a store with no "write if unchanged", a request that lies about its host, a file with many writers.')

# 1. SSM
Y = 150
head(Y, '1. A value in SSM: writing over another one', 'SSM has no "write only if it is still version 7". So a create is safe, and an update can only be checked after it.')
A = Y + 150
entity('V', 0, A, 'Value, in SSM', 'name: EXA_API_KEY', 'value', 'version: counts up by 1', 'expires', width=360)
entity('K', 0, A + 200, 'Key, one row', 'address: exa@weaver', 'owner, purposes', 'env: its names in env files', 'status: live, spent, revoked', width=360)
r1, b1 = box('put', 460, A - 20, 'put(name, value)', 'v = the version now, 0 if none\nanother value is there, and the caller did\n  not say "replace"?  refuse: WouldReplace\nv = 0:  create. SSM lets one caller win.\n        The other one judges again\nv > 0:  write over it. SSM answers a version.\n        Over v + 1, and no second try of my\n        own made it so? WriteRaced: somebody\n        wrote between. Mine is on top now,\n        theirs is in the SSM history', width=580); dot(1, r1 - 30, A - 44); mark('A', 436, A - 44)
text(1120, A - 20, 'Two machines renew one token', 24)
ce = table(1120, A + 26, [300, 330], [
 ('A reads version 7', ''),
 ('', 'B reads version 7'),
 ('', 'B writes. SSM says 8'),
 ('A writes. SSM says 9', ''),
 ('9 is not 8: WriteRaced', '')], ('A', 'B'))
text(1120, ce + 20, 'Found, not stopped. A person or the app\ndecides which token is the good one.', 18)
ya = choice('A', 1860, A - 20, 'How is an update kept safe?', 'write, then look at the version number', 'no second store', 'it finds a lost race, after it happened', ['the value in S3 with If-Match, as the logins: no race, but each program that reads SSM must move', 'a version row in DynamoDB: two stores to keep in step', 'a lock with an end time: each writer needs its store, and a slow holder can still write late'], 'WriteRaced shows up, or two machines renew one token on a schedule', width=640)

# 2. gate
Y = max(b1, A + 400, ce + 90, ya) + 70
head(Y, '2. The key gate: one request', 'Weaver reads web pages, so a page can give it orders. It holds a stand-in, and the real key joins the request after it has left Weaver.')
B = Y + 130
S = [('q1', 'the request', 'x-api-key: wsk_k3f...\nto api.exa.ai, through\nthe port of this role'), ('q2', 'find stand-ins', 'in the headers, the\nquery, and a body of\n1 MB at most'), ('q3', 'may it? for each one', 'known. This role\'s port.\nThe address dialed AND the\nHost header are its vendor.\nHTTPS'), ('q4', 'swap', 'first the audit line. No line?\n403, and the gate ends. Then\nthe key, only in the header or\nfield where the vendor takes it'), ('q5', 'the vendor', 'sees a normal request')]
for i, (k, t, d) in enumerate(S):
    box(k, i * 425, B, t, d, width=345, height=185)
    if i: arrow(S[i - 1][0], k)
dot(2, 315, B - 24); dot(3, 1165, B - 24); mark('B', 1251, B - 24)
box('no', 850, B + 260, '403', 'nothing is sent. An audit\nline and an alert', width=345, height=120); arrow('q3', 'no', 'one no')
box('yes', 1275, B + 260, 'audit', 'one line: key, role, host,\npath. Never the value', width=345, height=120); arrow('q4', 'yes')
text(0, B + 250, 'The stand-in is made from the role and the name\nof the key, with a secret of the gate. A new start\ngives the same stand-in, and one role can not\nguess that of another.', 18)
yb = choice('B', 2160, B, 'Where does the swap happen?', 'in a proxy on this Mac, that opens HTTPS for 13 hosts', 'works for each client, and each header that holds the key as plain text', 'the program must trust one more certificate', ['a gateway address: some clients cannot change theirs', 'a sandbox that swaps the key: on a Mac, one cannot run in another, and Weaver is in one'], 'vendors pin certificates, or want signed requests (my view)', width=640)
C = max(B + 430, yb + 30)
text(0, C, 'What a bad page can try', 24)
cr = table(0, C + 46, [560, 720], [
 ('send the stand-in to its own server', 'HTTPS: it arrives, and is worth nothing. HTTP: 403'),
 ('use plain HTTP and lie in the Host header', '403. Before 0.21.1 it got the real key'),
 ('another program uses Weaver\'s stand-in', '403 on the port of that program. On Weaver\'s port it works'),
 ('ask for an address inside this network', 'refused: only public addresses, and the checked one is dialed'),
 ('ask the right vendor to repeat the stand-in', 'the stand-in. Before 0.24.0 the real key came back'),
 ('open the env files, or my AWS sign-in', 'refused by the sandbox that Weaver runs in'),
 ('spend much money at the right vendor', 'works. The gate does not count. The vendor\'s limit must')], ('it tries', 'it gets'))
text(1440, C, 'Three holes that this page found', 24)
text(1440, C + 46, '1. The gate read the host from the Host header, and the client\nwrites that. Over plain HTTP, any server with "Host: api.exa.ai"\ngot the key. Now it looks at the address that it dials.\n2. It put the key wherever the stand-in was, a prompt too. A\nmodel that was asked to repeat it gave the key back. Now only in\nthe one place where the vendor takes it.\n3. The sandbox closed the env files, but not my AWS sign-in,\nand that opens every login. Now it closes each folder with a\nsecret.\nThe rule: name what is allowed. A list of what is bad has holes.', 18)

# 3. audit
Y = max(cr, C + 260) + 70
head(Y, '3. The audit: a change in the past must show', 'Each line carries the hash of the line before. Change a line, and its hash is wrong. Repair that hash, and the next line is wrong.')
D = Y + 140
for i, (n, p, h) in enumerate((('use 1', '""', 'a1'), ('use 2', 'a1', 'b7'), ('use 3', 'b7', 'c4'))):
    box(f'h{i}', i * 290, D, n, f'prev  {p}\nhash  {h}', width=210, height=120)
    if i: arrow(f'h{i-1}', f'h{i}')
dot(4, 180, D - 24); mark('C', -24, D - 24)
text(0, D + 150, 'hash = SHA-256 of prev and all fields of the line.\nNo secret in it: anybody can make a whole new chain.', 18)
r3, b3 = box('ap', 900, D - 20, 'append(line), several processes', 'take the lock of the file\nthe size is not the one I left?\n        read the last hash again\na half line at the end? start a new line\nwrite prev and hash, let go of the lock', width=560); dot(5, r3 - 30, D - 44)
text(900, b3 + 16, 'Before 0.22.0 each process kept its own last hash.\nautobrowse\'s file has 1,089 breaks in 9,689 lines\nfrom that. They stay, and are not attacks.', 18)
text(1540, D - 20, 'What does the check see?', 24)
ct = table(1540, D + 26, [390, 200], [
 ('a line changed', 'yes'), ('a line taken out, or moved', 'yes'), ('a half line after a crash', 'yes'),
 ('lines cut off the end', 'no'), ('the whole chain made again', 'no')], ('done to the file', 'it shows'))
text(1540, ct + 16, 'It counts the breaks, and says from which\nline the chain holds. So an old break does\nnot hide a new one.', 18)
yc = choice('C', 2220, D - 20, 'How does an edit show?', 'a hash chain, and logins that are traps', 'no key to keep', 'somebody who can write the file can make a new chain', 'a signature on each line: its key is on this Mac too, so the writer can fake it', 'the file must stand against its own writer: then send the last hash off this Mac (my view)', width=600)

Y = max(b3 + 90, ct + 90, yc, D + 260) + 60
head(Y, '4. Patterns')
P = [('Check after the write', 'No "write if unchanged"? Write, and compare the version\nthat comes back. You learn of the race.', 'env-store.ts'),
 ('Surrogate credential', 'The program holds a word that means the key in one\nplace only. Off this Mac it is worth nothing.', 'gate/plan.ts, addon.py'),
 ('Check what you use', 'Name and address are checked, and the checked address\nis the one dialed. A second lookup could differ.', 'addon.py'),
 ('Hash chain', 'Each line vouches for all lines before it.', 'chain.ts'),
 ('Short lock on a file', 'Held for one append. After 10 s with no sign of life it\nmay be taken over. A bad takeover costs a break that\nshows, not a password.', 'file-write.ts')]
Y = patterns(Y + 80, P) + 20
head(Y, '5. Edge case breakdown')
edges(Y + 80, [
 ('Two machines renew one token at the same moment. What happens?',
  'Both writes land, and SSM keeps the later one. Its writer gets version 9 where it expected 8, and is told: WriteRaced. The other machine still reads its own copy. Its token is in the SSM history too. To stop it, not only find it, the store must know "write if unchanged".'),
 ('Why is a hash chain not proof against its own writer?',
  'The hash needs no secret. Whoever can write the file can change a line and make every later hash again. Only a hash that is kept in another place shows it.'),
 ('The key gate dies. What does Weaver see?',
  'Its proxy ends with it, so every call of Weaver fails. No call goes around it, and with a stand-in it would be refused. launchd starts the gate again, with the same stand-ins.'),
 ('A web page shows a made-up stand-in, "wsk_" and 28 letters. Weaver reads it and asks its model. What happens?',
  'Nothing: the page is text in the body of the call, no key ever goes into a body, and the call goes out as it is. Until version 0.25 the gate refused it with 403, and each later call too while that page was in the talk. So one line on a page could stop a task. A made-up one in a header or in the query is still refused, with an alert: there it would stand where a key goes.'),
 ('The vendor answers "wrong key", and repeats the key in that message. What does Weaver see?',
  'The real key. The gate changes only the request. It passes the answer on as it came, and does not look for the key in it. So a vendor that repeats the key, in an error or on a test page, gives it to Weaver. From there a bad page could ask for it. The gate has no check for this. Whether one of the 13 hosts does it, this code does not say.\nFix: Add a step for answers that puts the stand-in back in place of each real key, in headers and body.'),
 ('A key leaked. I put the new one in the env file and end the old one at the vendor. Does Weaver go on?',
  'No, not until the gate starts again. The gate reads the env files once, at its start, and keeps the keys in memory. It goes on with the old key, and the vendor refuses it. After a new start it has the new key, and Weaver needs no change: its stand-in comes from the role and the name, not from the key. Nothing in this code sees that the file changed.\nFix: Watch the source files, and start again or send a new map when one changes.'),
 ('A program dies after the new token is in its env file, and before the name is marked "waiting". Who sends it to SSM?',
  'Nobody. put writes the token here first, then notes the name on a list of what SSM does not have yet, then writes to SSM. A crash between the first two steps leaves no note. This Mac reads its own copy, so all looks well here. Every other machine gets the old token. share finds nothing to send. It gets there only when the token is put again, with "replace".\nFix: Put the name on the waiting list before the write to the env file.'),
 ('The gate process hangs, but it does not die. Does Weaver still get real keys into its requests?',
  'Yes, and with no line in the audit for now. The proxy is a process of its own. It only checks that the gate is there, and that it can hand over the line. It does not wait until the line is on disk. When the gate goes on, it writes them all. When the gate is killed instead, those lines are lost, and nobody is told. The same few lines can be lost at any sudden end of the gate.\nFix: Let the addon wait until the gate answers that the line is on disk, and refuse after a short time.'),
 ('I remove EXA_API_KEY from SSM by mistake. How do I get it back?',
  'By hand, from the name removed/EXA_API_KEY. SSM deletes a value with all its old versions, so the code first copies the last value there. If that copy fails, nothing is deleted. Only the last value comes back. Its older versions and its end date are gone. The library has no command to put it back. If I make the name again and remove it again, the new copy replaces the first one. The key still works at the vendor all this time.')])
done()
