#!/usr/bin/env python3
# Devboard page "Architecture/Credvault/Logins in AWS": what AWS holds, who may touch it, how the Mac gets in, and the ways back
# redraw: ~/.agents/skills/excalidraw-skill/scripts/redraw.sh designs/book/logins_in_aws.py "Architecture/Credvault/Logins in AWS"
import sys
from pathlib import Path
sys.path.insert(0, str(Path.home() / '.agents/skills/excalidraw-skill/scripts'))
from board import arrow, box, choice, done, dot, edges, head, mark, patterns, shape, table, text, top

here = 'Architecture/Credvault/Logins in AWS'
top(here, 'credvault: logins in AWS', 'All my logins are one file in S3. What does AWS do for them, who may open that file, and what is the way back from a bad day? How a save works is on "One login edit". A black dot is a pattern.')

# 1. before and now
Y = 150
head(Y, '1. Until December 27: rows in SSM. Now: one file in S3', 'SSM is a list of names, each with one small value. It is good for one API key. A login is more than one value.')
A = Y + 150
text(0, A - 20, 'Before', 24)
for i, (n, v) in enumerate((('github', 'password, seed ...'), ('github, roles', 'main'), ('history/github', 'the older states'))):
    shape(f'r{i}', 'document', 0, A + 30 + i * 112, n, width=210, height=90); text(232, A + 58 + i * 112, v, 18)
text(0, A + 376, 'One login, several rows. A save\nwrites them one after the other.', 18)
text(520, A - 20, 'Now', 24); shape('one', 'bucket', 520, A + 40, 'v1.json.gz', width=170, height=140)
text(520, A + 200, '896 logins and their history,\n60 KB packed. One write\nchanges all of it, or nothing.', 18)
e = table(900, A - 10, [410, 400, 440], [
 ('write only if nobody else did', 'no. You see it afterwards', 'yes: If-Match'),
 ('change two logins together', 'no: it can stop between them', 'yes: one write'),
 ('ask "is there anything new?"', 'one call for each login', 'one call, 72 ms'),
 ('read all of it', '24 to 39 s', '84 ms'),
 ('older states', '100, and gone when you delete', '100 in the file, and 30 days of files'),
 ('a bad write can hurt', 'one login', 'all of them: so there is a guard'),
 ('code around it', '800 lines of rules', 'merge, guard, write')], ('', 'rows in SSM', 'one file in S3'))
text(900, e + 16, 'Three reviews each found one more way to lose a change in the 800 lines. The store was missing one\nthing, and no code around it could give it. So the store changed, not the code.', 18)

# 2. who
Y = max(e + 80, A + 440) + 60
head(Y, '2. Who may open it?', 'AWS asks two lists. The one of the caller must say yes, and the one on the bucket must not say no. One no wins over every yes. An owner is somebody else who uses an app of mine, with a file of their own.')
B = Y + 150
shape('u1', 'user', 0, B, 'me, signed in'); shape('u2', 'key', 0, B + 150, 'the S3 key\nof this Mac'); shape('u3', 'user', 0, B + 330, 'another owner')
r, b = box('idp', 330, B - 10, 'the list of the caller', 'me             administrator: all\nthe S3 key     10 buckets by name.\n               This one is not there\nanother owner  owners/<name>/...\n               and nothing else', width=470); dot(5, 306, B - 34)
r2, b2 = box('bp', 930, B - 10, 'the list on the bucket', 'no, for everybody, when:\n1. the caller is not me, and not the\n   role of the owners\n2. it is not HTTPS\n3. it is a write that does not say\n   which file it replaces\n4. it deletes', width=470); dot(1, 906, B - 34); dot(2, r2 - 30, B - 34)
shape('obj', 'bucket', 1520, B + 30, 'the file', width=150, height=130)
for u in ('u1', 'u2', 'u3'): arrow(u, 'idp')
arrow('idp', 'bp', 'yes'); arrow('bp', 'obj', 'no "no"')
C = max(b, b2, B + 460) + 30
cr = table(0, C, [560, 1180], [
 ('a program with the S3 key of this Mac reads it', 'No, two times. And that key is a plain file on this disk, so this matters'),
 ('a bad page steers Weaver', 'No: its sandbox closes my AWS sign-in. Until December 31 it did not, and this page found that'),
 ('a new user, made administrator', 'No: the bucket names two callers. But they could change that list. It stops mistakes, not an attack'),
 ('my own script writes with no condition', 'No. The rule is in the bucket, so no bug in a program goes around it'),
 ('I press "delete" in the AWS console', 'No. Only the clock of the bucket removes things: old files after 30 days')], ('who tries', 'what happens'))
ya = choice('A', 2010, B - 20, 'Who holds the key that the file in S3 is sealed with?', 'AWS does. It is sealed on their disks, and opens for a caller that may read it', 'no key of ours to lose. A new Mac needs only my sign-in', 'whoever gets my AWS sign-in has every password as plain text', ['our own key, from the Keychain: AWS sees noise. Lose the key and all copies in S3 are gone', 'our own key in KMS, $1 a month: a second list of who may open it, and a line for each use'], 'one more person or program gets rights in this AWS account', mine=True); mark('A', 1600, B)

# 3. getting in
Y = max(cr, ya) + 60
head(Y, '3. How does the Mac get in, with no lasting key?', 'The key of the logins is my sign-in at AWS. It ends. The login that renews it is on this disk too, but only sealed.')
D = Y + 150
S = [('s1', 'sign in', 'user, password, and a\n6-digit code worked out\nfrom a seed'), ('s2', 'a session', 'up to 12 h. Then a\nprogram signs in again'), ('s3', 'a short key', 'ends after 15 min. The\nsession makes the next\none'), ('s4', 'ask S3', 'has the file changed?\nOnly then it is sent')]
for i, (k, t, d) in enumerate(S):
    box(k, i * 425, D, t, d, width=345, height=150)
    if i: arrow(S[i - 1][0], k)
dot(4, 1165, D - 24); mark('B', -24, D - 24)
F = D + 200
text(0, F, 'A circle, and how it opens', 24)
text(0, F + 46, 'The password of AWS is in the file, and the file is in AWS. On this Mac the sealed copy opens the circle: the\nprogram reads the AWS login there, and signs in. On a new Mac I type that one login by hand, once. So that one\nmust also be somewhere that is not a computer.', 18)
text(1130, F, 'The session ended. What stops?', 24)
text(1130, F + 46, 'Nothing at first. Reads use the copy on this Mac.\nA change waits in the log here, and is told.', 18)
yb = choice('B', 2010, D - 20, 'A lasting key, or a session?', 'a session, from my own sign-in', 'no plain file on this disk opens the logins for long', 'it ends, and until the next sign-in changes wait here', ['the S3 key of this Mac: always works, and one leaked file is every password', 'a role for the machine itself: right for a server in AWS, and a Mac is not one'], 'a server must read the logins: then a role of its own, for its own few', mine=True)

# 4. ways back
Y = max(F + 130, yb) + 60
head(Y, '4. The ways back', 'Nothing is ever changed in place. A new file goes on top, and going back is one more file on top.')
G = Y + 170
V = [('v1', 'save 50', 'fine'), ('v2', 'save 51', 'a bug: 40\nlogins wrong'), ('v3', 'save 52', 'one good\nchange'), ('v4', 'save 53', 'rollback to 50')]
for i, (k, n, d) in enumerate(V):
    shape(k, 'document', i * 230, G, n, width=150, height=110); text(i * 230, G + 124, d, 18)
    if i: arrow(V[i - 1][0], k)
arrow('v1', 'v4', 'the logins of 50', via=(420, G - 60)); dot(3, 666, G - 24)
text(0, G + 190, 'Rollback first lists the logins that will change, and writes only with a yes.\nIt takes the good change of save 52 back too. That one is still in the\nhistory of its login, one command away.', 18)
g = table(980, G - 30, [390, 430, 130], [
 ('one login is wrong', 'creds restore <site> <version>', '100 states'),
 ('many logins are wrong', 'creds rollback <save>', '30 days'),
 ('the file cannot be read', 'creds rollback <save>', '30 days'),
 ('S3 is away', 'nothing to do: the copy here', ''),
 ('this Mac is gone', 'a new Mac, and the AWS login by hand', ''),
 ('the AWS account is gone', 'the copy here, into a new bucket', '')], ('what went wrong', 'the way back', 'how far'))
yc = choice('C', 2010, G - 40, 'Is one bucket enough?', 'one bucket, with its old files of 30 days, and the sealed copy on this Mac', 'two places that fail for different reasons, for about a cent a month', 'who takes over my AWS user can change the list and delete it all. Then only this Mac has it', ['Object Lock: for 30 days nobody can delete an old file, no administrator either', 'a copy in a second AWS account: one more account to keep safe'], 'now, to Object Lock. It costs nothing', mine=True); mark('C', 126, G - 24)

# 5. numbers
Y = max(g, G + 290, yc) + 60
head(Y, '5. In numbers', 'Speed: 25 reads each, from this Mac, on December 26. The rest: December 31.')
H = Y + 110
h1 = table(0, H, [430, 420], [
 ('is there anything new?', '72 ms, 1 in 20 over 79 ms'),
 ('the whole file', '84 ms, 1 in 20 over 97 ms'),
 ('saves a day', '3 to 28'),
 ('questions a day', 'about 860')], ('speed, and how often', ''))
h2 = table(940, H, [430, 520], [
 ('size', '60 KB, and 2 KB more each day'),
 ('at that speed it has 5 MB', 'in about 7 years. Then look again'),
 ('old files kept', '52, of 5 days: 3 MB'),
 ('cost a month, worked out', '1 or 2 cents, nearly all for the questions')], ('size, and price', ''))

# 6. what stayed
Y = max(h1, h2) + 60
head(Y, '6. What stayed in SSM', '271 settings, API keys and tokens. Each one is a single value, so a save cannot stop half way.')
K = Y + 140
shape('pr', 'terminal', 0, K, 'a program'); shape('nm', 'lock', 430, K - 10, '/config/\nEXA_API_KEY', width=200, height=110); shape('no', 'ghost', 430, K + 150, 'the other 270', width=200, height=80)
arrow('pr', 'nm', 'one name'); mark('D', 406, K - 34)
text(720, K - 10, 'A program can get the right to one name.\nIt then cannot read the next one. With one\nfile, the right to a key is the right to all.', 18)
text(720, K + 90, 'Four other rows are there too: my cards, my\naddress for a purchase, the S3 key of this\nMac, and one row of another project.', 18)
kt = table(1240, K - 20, [330, 300], [
 ('one value', 'at most 4 KB'),
 ('older versions', '100, with the row'),
 ('price', 'free, up to 10,000 rows'),
 ('two writers at once', 'found, not stopped')], ('SSM', ''))
yd = choice('D', 2010, K - 30, 'Why are the API keys not in the file too?', 'they stay in SSM, a row for each', 'a right for one name. And there was no fault to repair', 'two stores to know, and SSM cannot say "write if unchanged"', ['in the file: one store. But a program that needs one key could read every password', 'AWS Secrets Manager: it can change keys by itself, for $0.40 a secret: $108 a month'], 'two machines often renew one token: then that token gets a file of its own', mine=True)

Y = max(kt, yd, K + 260) + 60
head(Y, 'Weak today', 'What I would work on next.')
w = table(0, Y + 100, [520, 1480], [
 ('Nobody sees who read the file', 'AWS writes down reads of a bucket only when you ask it to, and here nobody did. A thief with my sign-in leaves no line'),
 ('My AWS user may do everything', 'It is an administrator, so one stolen session is more than the logins. A user for daily work, with less, would be better'),
 ('No Object Lock', 'See C. A bad session could remove the file and all its old ones')], ('what', 'why it matters'))

Y = w + 60
head(Y, '7. Patterns')
P = [('Deny wins', 'The bucket says no to all but two callers. A right given\nsomewhere else by mistake does not reach it.', 'OnlyWilliamAndOwners, logins.tf'),
 ('The store holds the rule', 'A write with no condition is refused by S3. A new tool,\nor an old one, cannot forget it.', 'ConditionalWritesOnly, logins.tf'),
 ('Never change in place', 'Each save is a new file, and an undo is one too. So an\nundo can be undone.', 'rollback(), vault.ts'),
 ('Short-lived keys', 'A key that ends in 15 min is worth little to a thief, and\nnobody must remember to change it.', 'aws login'),
 ('A role that reads its tag', 'One role for all owners. The session carries a name, and\nthe rule has that name in its path.', 'aws:PrincipalTag/owner, owners.tf')]
Y = patterns(Y + 80, P) + 20
head(Y, '8. Edge case breakdown')
edges(Y + 80, [
 ('A site was hacked, and I changed its password. Where is the old one still, and is that bad?',
  'In the history of its login, up to 100 states, in the old files of the last 30 days, and in the sealed copy here. That is fine: the site does not take it any more. It is bad only if another site has the same one.'),
 ('A new program has administrator rights and writes an empty file. What stops it?',
  'The bucket asks who it is: only two callers may write. As me, it must also name the file it replaces. The guard against a small file is in our program, not in S3, so a program of its own gets past that. Then: rollback, for 30 days.'),
 ('Why is "one file for all" fine here, and wrong for a shop with a million users?',
  'Here one person saves up to 28 times a day, and all of it is 60 KB. A million users save all the time, and each save would wait for all others and send everything. They need a row each.'),
 ('My AWS account is gone. I make a new bucket and call init with no logins. Do my Macs fill it?',
  'No, it goes the other way: the empty file wins. init makes a file with no logins and the next version number. Each Mac takes the higher version and drops its full copy. init does not warn, also when this Mac still holds every login. A new bucket has no old versions, so rollback cannot help. Only the last 8 local states on each Mac can still have them. The right way is to read all logins here first, and give them to init.\nFix: Let init refuse an empty start when this Mac holds a file with logins, or use that file.'),
 ('My AWS sign-in is stolen for ten minutes. Is it enough to change the AWS password?',
  'No. Ten minutes are enough to read the whole file, and in it all is plain text. It has the passwords, the seeds that make the 6-digit codes, the recovery codes and the private keys of passkeys. So a new password alone does not close an account: the thief can still make its codes. Each account needs a new password, a new seed, new recovery codes and new passkeys. No list shows if the file was read, so all 896 count as read.'),
 ('I roll the file back after a bug. Another Mac was offline with one wrong change of that bug in its log. Is it gone?',
  'No, it can land after the rollback. rollback changes the file in S3, but not the log on another Mac. That change says "was good, now wrong". After the rollback the field is good again, so it fits, and the wrong value goes in with the next save there. No clash is shown. So each Mac needs a look at status first, which lists what waits. take with overwrite drops such a change.\nFix: Let each edit carry the file version it was made on, and make it a clash when a rollback came after that version.'),
 ('I roll back to save 50. Since then I used one recovery code and one passkey at a site. What is wrong now?',
  'The used recovery code is back in the list, and the site will refuse it. A rollback takes the list of save 50 as it was. The passkey is fine. It has a counter that goes up with each use, and a site can refuse a lower one. So the merge keeps the higher number, also in a rollback. The list of changes before the "yes" names recoveryCodes. The list without the used code stays in the history of that login.'),
 ('A program goes wrong and reads logins all day, as fast as it can. What does AWS bill me for it?',
  'About 50 cents to one dollar a month for each such program. One answer from S3 serves all reads of a process for 2 s, so it can ask at most 43,200 times a day. Today all my programs together ask about 860 times, for 1 or 2 cents a month. That is 50 times more. The limit is for each process, so ten of them cost ten times that. Nothing counts reads or gives an alert: the alert counts only saves.'),
 ('The key in the Keychain of this Mac is deleted. S3 works. Can the programs here still read logins?',
  'No, every read and every save fails here. The code finds no key and makes a new one. That one cannot open the sealed files on this disk. An error names the newest file, and the good file in S3 is not used in its place, because changes that never reached S3 can be in the local one. When I move the folder away, the next read gets all from S3. The changes that waited here are then lost.')])
done()
