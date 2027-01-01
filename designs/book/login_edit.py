#!/usr/bin/env python3
# Devboard page "Architecture/Credvault/One login edit": how a change of a login reaches S3, is merged there, and how processes on one Mac share it without a lock
# redraw: ~/.agents/skills/excalidraw-skill/scripts/redraw.sh designs/book/login_edit.py "Architecture/Credvault/One login edit"
import sys
from pathlib import Path
sys.path.insert(0, str(Path.home() / '.agents/skills/excalidraw-skill/scripts'))
from board import arrow, box, choice, done, dot, edges, entity, head, mark, patterns, shape, table, text, top

here = 'Architecture/Credvault/One login edit'
top(here, 'credvault: one login edit', 'A changed password on this Mac, and another change on another Mac, in the same minute. Neither may be lost. A black dot is a pattern, listed at the end.')

# 1. the edit
Y = 150
head(Y, '1. Keep the change, not the login', 'An app reads a login, works for a minute, and writes it back. Written whole, it would bring back every field that changed in that minute.')
A = Y + 150
entity('L', 0, A, 'Login file, in S3', 'format, version', 'logins: site -> login', 'history: site -> 100 states', 'saves: the last times', width=400)
entity('E', 0, A + 200, 'Edit', 'id: made once', 'at, by', 'sites: site -> its fields', 'field: was, now', 'withdrawn', width=400)
r1, b1 = box('put', 500, A - 20, 'put(site, login)', 'check S3 for a newer file, 3 s at most\nedit = only the fields that differ from\n       what this caller had read:\n       { password: { was, now } }\nadd edit to the log, on this disk\nsend the log to S3, 10 s at most\nno answer? it stays in the log', width=520); dot(1, r1 - 30, A - 44); arrow('put', 'E')
text(1120, A - 20, 'When is a put refused?', 24)
text(1120, A + 26, 'Only when the caller did not read it first, and one of:\n1. a login is there that we never put\n2. it brings an old value back, or nothing new\n3. the login was removed since', 20)
text(1120, A + 150, 'Then nothing is kept: ReadFirst. The caller\nreads again. replace: true skips this.', 18)
text(1120, A + 216, 'Nothing sends the log by itself. The next change,\nor "creds push", takes it along.', 18)
ya = choice('A', 1740, A - 20, 'Two changes of one login. How do they meet?', 'field by field, with what was and what is now', 'a new password and a new phone number both land', 'the same field twice is a clash. A person says which', ['the last one wins: a password is lost (my view)', 'refuse any change of a changed login: a password and a code never meet (my view)'], 'a clash every week: then one change of a login at a time (my view)', width=700)

# 2. save
Y = max(b1, A + 400, ya) + 70
head(Y, '2. The save: read, merge, look again, write if nobody else did')
B = Y + 110
S = [('n1', 'read the file', 'whole, readable, and\nnot older than the copy\nhere. Else: stop'), ('n2', 'land the edits', 'each edit, in order. Its id\nis in the history: it landed\nbefore, drop it'), ('n3', 'guard', 'compare old and new. Only\nlogins an edit names may\ndiffer, and only its fields'), ('n4', 'PUT, If-Match', 'S3 writes only if the file\nis still the one we read'), ('n5', 'settle', 'the new file here, and\nthe landed edits leave\nthe log, in one step')]
for i, (k, t, d) in enumerate(S):
    x = i * 425; box(k, x, B, t, d, width=345, height=165)
    if i: arrow(S[i - 1][0], k)
dot(2, 740, B - 24); mark('A', 401, B - 24); dot(3, 1165, B - 24); dot(4, 1590, B - 24)
arrow('n4', 'n1', 'somebody wrote first: again, 8 times at most, with a pause', via=[(1447, B + 260), (172, B + 260)])
C = B + 330
text(0, C, 'Does this edit land? For each field', 24)
table(0, C + 46, [430, 420], [
 ('the field still has "was"', 'yes: write "now"'),
 ('the field has "now" already', 'yes, nothing to do'),
 ('something else is there', 'clash: it waits, and is told'),
 ('passkeys, roles, details', 'merged item by item'),
 ('used recovery codes', 'taken out of any set'),
 ('a passkey counter', 'the higher one stays'),
 ('remove a login', 'only if it is the one I saw')], ('in S3 now', 'then'))
text(930, C, 'It dies, or the answer is lost ...', 24)
cr = table(930, C + 46, [470, 590], [
 ('the site has the new password,\nthen a crash', 'it was saved as "trying" before that click. The\nnext sign-in types it first, then the old one'),
 ('before the log is written', 'nothing was kept, and put did not return'),
 ('after the log, before the PUT', 'the next save of any process sends it'),
 ('after the PUT, answer lost', 'its id is in the history: dropped, not done twice'),
 ('S3 is down for an hour', 'reads use the copy and the log. Changes wait'),
 ('the file in S3 is broken', 'saves stop. rollback: old logins, a new version')], ('when', 'then'))
text(2080, C, 'The guard is one more pair of eyes', 24)
text(2080, C + 46, 'All logins are in one file, so one bug in the\nmerge could hurt all of them. The guard\nshares one small helper with it. 13 checks: the\nversion is one higher, every login that no\nedit names is the same, no history is gone,\nand the packed bytes open to the same file.', 18)

# 3. local
Y = max(cr, C + 330) + 70
head(Y, '3. Several processes on one Mac, and no lock', 'A process can sleep with a lock in its hand. Taking over such a lock has lost changes before. So there is none.')
D = Y + 150
r3, b3 = box('ch', 0, D - 20, 'change the local state', 'had = open the highest number, n\nwrite the new state to a temp file, sync\nlink(temp, n + 1)     name taken: again\nsync the folder\nlook back: is n + 1 really mine?\n                      no: again\nremove all but the last 8', width=520); dot(5, r3 - 30, D - 44); mark('B', -24, D - 44)
for i, n in enumerate(('...96', '...97', '...98', '...99')): shape(f'f{i}', 'document' if i < 3 else 'ghost', 640 + i * 170, D, n, width=120, height=130)
text(640, D + 160, 'Each file is a whole state, sealed. The highest number\ncounts. link() fails when the name exists, so only one\nprocess makes number 99.', 18)
text(1360, D - 20, 'Why look back?', 24)
text(1360, D + 26, 'A process sleeps before its link. Others make 99,\n100, ... 110, and clean 99 away. Now the name 99 is\nfree again, and its link works: an old state that\nnobody will read. Each state lists the last 200\nwrites, so it sees that 99 was somebody else\'s.', 18)
yb = choice('B', 2010, D - 20, 'How do processes on one Mac take turns?', 'numbered files, and link() decides', 'a dead or sleeping process blocks nobody', 'each change writes the whole state, with two syncs', 'a lock file: two took over one stale lock, and lost saved changes', 'a change gives up after 300 tries (my view)')

Y = max(b3, yb, D + 260) + 60
head(Y, '4. Patterns')
P = [('Write-ahead log', 'The change is on disk before anything leaves. A crash\nor a dead network only delays it.', 'login-file.ts'),
 ('Idempotency key', 'The id of the edit goes into the history with it. Sent\ntwice, it lands once.', 'land(), login-doc.ts'),
 ('Independent check', 'A second piece of code that asks: may this result be\nwritten at all?', 'guard(), login-doc.ts'),
 ('Optimistic concurrency', 'No lock. If-Match fails when somebody was first: read,\nmerge and try again.', 'save(), vault.ts'),
 ('Compare and swap on files', 'The name of the next number is the lock, and it lasts\nfor one system call.', 'login-file.ts')]
Y = patterns(Y + 80, P) + 20
head(Y, '5. Edge case breakdown')
edges(Y + 80, [
 ('The PUT landed, but the answer was lost. Is the change made twice?',
  'No. The edit has an id that was made once. The history in S3 has that id, so the next save drops the edit. After 100 later states of that login the id can be gone. Then it is always a clash, also when the field is back at its old value, so there is no second write.'),
 ('S3 is down for an hour. Who feels it first?',
  'A machine that never had the logins: it has no copy, so its reads fail. All others read their copy with their own changes on top. When S3 is back, the next save takes the changes along.'),
 ('Ten times the saves: what breaks?',
  'Nothing: 280 a day is few. At about one save a second, or 5 MB, all savers race for the one object. Then the logins move to rows with a conditional write, as in DynamoDB.'),
 ('I remove the login "github" on one Mac. Another Mac is offline and changes its password. Does the login come back?',
  'Not by itself. The offline change was made on a login that is gone, so it is a clash and waits. S3 has no login, but the other Mac still shows its own. A person picks. share makes the login again, with the new password. take lets the removal stand. If the offline change was not the password, share refuses. The whole login would come back with a password that was only read, and that one can be old.'),
 ('A loop changes the password of one login 100 times in an hour. Can I still go back to the good one?',
  'Not with restore. The history keeps 100 states of a login, so the 100th bad save pushes the good one out. With no other saves in that hour, the alert comes at save 101, one too late. It also only tells me, and stops nothing. The way back is then rollback, which takes an old version of the whole file from S3. That works for 30 days.\nFix: Let the alert come well before the history is full, for example at 50 saves in an hour, or also count the saves of one login.'),
 ('By mistake, a program saves 1 MB of random text as a detail of one login. What stops it?',
  'Nothing. A detail is a named fact beside the password, and its length has no limit. The file grows from 60 KB to over 1.5 MB, because the text is in the login and in its history. Each later change of that login stores the text again. After five more changes the file has 5.3 MB. Every save of any login sends all of it. Taking the detail out does not help at once: the old states keep it until 100 newer ones come.\nFix: Give each field, or the whole login, a largest size in the schema or in the guard.'),
 ('S3 takes the connection and never answers. I save ten logins, one after another. How long does it take?',
  'About 33 seconds. The first put takes 6 s: 3 s for the check before the edit, and 3 s for the read inside the save. That check is then off for 30 s, so each later put takes 3 s. No change is lost: all ten wait in the log, and one later save sends them together. If S3 answers reads and only the PUT hangs, each put takes 10 s.'),
 ('A new Mac has never reached S3, and I save a login for "github". S3 has one already. Who wins?',
  'The one in S3, until a person picks. The new Mac has no file to compare with, so put cannot say ReadFirst. It keeps my login in the log and shows it here. list fails with NeverRead, because a short list would look complete. When S3 answers, the edit says "there was no login", and there is one. That is a clash. share then puts mine in S3, and take keeps the other.'),
 ('I release a version that writes file format 2. One Mac still runs the old version. What can it do?',
  'It can read, but not save. The old version opens a file with a higher format if its main parts have the same shape, and it keeps fields that it does not know. A save stops with "newer" before anything is sent. The change waits in the log of that Mac until the program there is updated. If the main parts have another shape, the file is refused, and reads use the last copy on that Mac.')])
done()
