#!/usr/bin/env python3
# Devboard page "Architecture/Credvault/Main diagram": each part shows only what it promises. The hard parts are on the other pages
# redraw: ~/.agents/skills/excalidraw-skill/scripts/redraw.sh designs/book/main.py "Architecture/Credvault/Main diagram"
import sys
from pathlib import Path
sys.path.insert(0, str(Path.home() / '.agents/skills/excalidraw-skill/scripts'))
from board import arrow, choices, done, mark, promises, shape, text, top

here = 'Architecture/Credvault/Main diagram'
T = top(here, 'credvault: logins and keys that programs use and nobody reads', 'A library inside each app, and one small process, the key gate. For the apps of one person on a few machines. Each part shows only what it promises.',
 ('It must', '1. give a login, also when S3 is down\n2. take a change, and send it later if it must\n3. keep API keys and tokens, with their end dates\n4. go back to an older login, or an older file\n5. let a program use a key that it cannot read'),
 ('It must hold', '- a change is on this disk before it is sent\n- S3 is written only over the copy that was read\n- a change of several logins lands whole, or not\n- no save touches a login that no change names\n- a listing shows names, never a secret'),
 ('Entities', 'Login      one account: password, codes, passkeys\nLogin file all logins and their history\nEdit       a change: what was, what is now\nValue      a named secret, in SSM\nKey        an API key: owner, purpose, status\nUse        one line for each use of a secret'),
 ('Load', 'about 900 logins, one file, 60 KB packed\n3 to 28 saves a day\nabout 130 uses of a secret a day\n51 keys on 13 hosts behind the gate\na check with S3: 72 ms')) + 60

shape('mac', 'zone', 0, T, 'This Mac', width=2560, height=1150)
shape('out', 'zone', 2700, T, 'AWS, and the vendors', width=440, height=1150)
W = T + 60
shape('app', 'worker', 80, W + 200, 'autobrowse', width=200); text(60, W + 330, 'Signs in to sites. It calls\nthe library, in its own\nprocess. No server.', 18)
end = promises('lib', 640, W, 'What the library does', 'Functions, not a service.', [
 ('get', 'read a login', 'a copy is here, or S3 answers', 'the newest one that S3 gave in 3 s'),
 ('put', 'change a login', 'it says what it had read', 'kept here. In S3 now, or later'),
 ('undo', 'go back', 'one of the last 100 states', 'that one is the login again'),
 ('val', 'store a value', 'the name is free, or "replace"', 'here and in SSM'),
 ('use', 'record a use', 'a secret went somewhere', 'one line, tied to the line before'),
 ('trap', 'read a trap', 'a login nobody should use', 'a line, an alert, and an error')], w=1080, a=260, b=660)
arrow('app', 'lib')
shape('dir', 'folder', 1920, W + 60, 'sealed folder'); arrow('get', 'dir'); arrow('put', 'dir')
text(1880, W + 190, 'All logins, and the changes\nthat wait. The key to open it\nis in the Mac\'s Keychain.', 18); mark('B', 2060, W + 40)
shape('s3', 'bucket', 2850, W + 60, 'one S3 object'); arrow('dir', 's3', both=True); text(2290, W + 48, 'S3 is written only if\nnobody else changed it.', 18); mark('A', 2970, W + 40)
text(2740, W + 240, 'The logins and their\nhistory, 60 KB. Who may open\nit: page "Logins in AWS".', 18)
shape('ssm', 'lock', 2860, W + 330, 'AWS SSM'); arrow('val', 'ssm'); mark('D', 2950, W + 310)
text(2740, W + 480, 'Keys and tokens, one\nvalue for each name.', 18)
shape('aud', 'notebook', 1910, W + 410, 'audit', width=170); arrow('use', 'aud'); arrow('trap', 'aud')
text(1880, W + 560, 'Names and pages, never\na value.', 18)

G = T + 720
text(50, G, 'The key gate: a program uses a key that it does not have', 26)
shape('wv', 'agent', 90, G + 110, 'Weaver'); shape('stand', 'key', 440, G + 110, 'a stand-in'); shape('g', 'gate', 860, G + 100, 'may it?'); shape('swap', 'step', 1240, G + 100, 'put the real\nkey in', width=230, height=100); shape('ven', 'api', 2830, G + 100, 'the vendor')
arrow('wv', 'stand'); arrow('stand', 'g', 'every request'); arrow('g', 'swap', 'yes'); arrow('swap', 'ven', 'HTTPS'); mark('C', 416, G + 90)
shape('no', 'bell', 1262, G + 280, '403, alert'); arrow('g', 'no', via=(1090, G + 170))
text(50, G + 260, 'A model that reads web pages.\nA page could tell it to send its\nkeys away.', 18); text(400, G + 260, 'wsk_... in place of the\nkey. Worth nothing\noff this Mac.', 18)
text(740, G + 240, 'This stand-in, this port,\nthis host, and HTTPS.\nA no: nothing is sent.', 18)
text(1560, G + 260, 'The key goes only where this vendor takes it: a header, or\na field of the address. In a prompt the stand-in stays, so\na model that repeats it says nothing. The gate opens the\nencrypted traffic only for 13 hosts of vendors, so the\nprogram must trust its certificate.', 18)
shape('src', 'code', 1300, G - 90, 'env files'); arrow('src', 'swap'); text(1420, G - 70, 'Two files on this disk.\nA sandbox closes them for Weaver.', 18)

y = T + 1210
text(0, y, 'Choices', 32)
choices(y + 70, [
 ('Where do the logins live?', 'one S3 object with all logins and their history', 'one write lands a change of several logins, whole', 'each save sends the whole file, and one bad write could hurt every login: so a last check before it', ['rows in SSM: a save can stop half way', 'one object for each login: a rename touches two', 'DynamoDB: a new system, with no gain at 900'], 'the file passes 5 MB, or a save each second'),
 ('Two machines change one login. Who wins?', 'merge by field. The same field twice: a person decides', 'no password is lost in silence', 'a clash waits for a person, and later changes of that site wait too', 'the last writer wins: it loses a password (my view)', 'a clash every week: then one change of a login at a time (my view)'),
 ('How is a key kept out of a program?', 'a stand-in in the program, a proxy that swaps it', 'any client, any header with the key as plain text, no address to change', 'a Python proxy, and its certificate. It does not stop spending on the right vendor', ['a gateway address: some clients cannot change theirs', 'a sandbox that swaps the key: on a Mac, one cannot run in another, and Weaver is in one'], 'vendors want signed requests (my view)'),
 ('May a write replace another value?', 'not unless the caller says "replace"', 'one rule, in one place', 'each caller that means it must say so', ['a check in each tool: the next tool forgets', 'only add, never replace: each reader must learn it'])])
done()
