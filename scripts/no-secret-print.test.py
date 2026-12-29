#!/usr/bin/env python3
"""python3 scripts/no-secret-print.test.py

Each command is judged and then really run in a folder with a made-up env file. A command that
prints a secret must be blocked, and one marked `free` must pass and print none.
"""
import importlib.util
import os
import subprocess
import sys
import tempfile
import time

here = os.path.dirname(os.path.realpath(__file__))
spec = importlib.util.spec_from_file_location("guard", os.path.join(here, "no-secret-print.py"))
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

KEY, PASS, PEM = "sk-made-Up9f8e7d6c5b4a3210", "hunter2222", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC"
ENV = f"# made up\nPORT=4780\nBASE_URL=https://test.example.com\nexport OPENAI_API_KEY={KEY}\nDB_PASS='{PASS}'\nDB_HOST=localhost\n"

BLOCK = r"""
cat .env
cat ./.env | head -5
cat .env*
head -c 100 .env
tail -3 one.env
grep OPENAI .env
grep -n "KEY" .env | cut -c1-40
grep -v PORT .env
grep -rn OPENAI . --include=.env
cut -d= -f2 .env
sed -n 1,9p .env
sed 's/PORT/x/' .env
awk '{print}' .env
sort < .env
while read l; do echo "$l"; done < .env
F=.env; cat $F
F=one; cat "$F.env"
for f in .env package.json; do cat "$f"; done
ls .env | xargs cat
find . -name .env -exec cat {} ;
echo "$(cat .env)"
x=1 && (cat .env)
bash -c 'cat .env'
cd sub && cat ../.env
cat sub/../.env 2>/dev/null
set -a; . ./.env; set +a; echo $OPENAI_API_KEY
python3 -c "print(open('.env').read())"
python3 - <<'E'\np='.env'\nfor l in open(p): print(l)\nE
node -e "console.log(require('fs').readFileSync('.env','utf8'))"
cat <<E | sh\ncat .env\nE
sh <<'E'\ncat .env\nE
base64 < .env | base64 -d
cut -d= -f1 pem.env
diff .env package.json
nl .env
env
env | grep MADE_UP
env | sort | head -400
printenv MADE_UP_KEY
printenv
"""

FREE = r"""
ls -la .env
ls .env* 2>/dev/null
test -f .env && echo there
stat -f %z .env || stat -c %s .env
cp .env /tmp/no-secret-print-copy.env && rm /tmp/no-secret-print-copy.env
grep -c KEY .env
grep -q KEY .env && echo has-key
grep -l KEY .env
grep PORT .env
grep "BASE_URL\|PORT" .env* | head
grep -n KEY .env | sed 's/=.*/=…/'
grep -o '^[A-Z_]*=' .env
cut -d= -f1 .env
cat .env | cut -d= -f1 | sort
cat .env | wc -l
sed 's/=.*//' .env
awk -F= '{print $1}' .env
awk -F= '/^[A-Z_]+=/{print $1}' .env
env | grep '^PWD'
for f in .env one.env; do echo "$f $(cut -d= -f1 $f | wc -l)"; done
F=.env; grep -c = $F
cat .env > /dev/null
cat .env.example
echo "the key is in .env"
echo 'node_modules/\n.env' > ignore
cat > note.md <<'E'\nThe key is in `~/x/.env`. Run: cat .env\nE
python3 - <<'E'\ns=open('package.json').read()\ns=s.replace('a', 'reads .env')\nprint(len(s), 'keys in `.env`')\nE
python3 -c "import os; print(len(os.environ))"
grep -n "process\.env" package.json
grep -rn "\.env" package.json
set -a; . ./.env; set +a; echo "port $PORT"
[ -n "$(printenv MADE_UP_KEY)" ] && echo set
env | cut -d= -f1 | grep -c .
env | grep -c .
env | grep '^MADE_UP_PLAIN'
env FOO=1 true
git status --short .env
cat plain.env
cat .npmrc
"""

bad = 0
os.environ.update(MADE_UP_KEY=KEY, MADE_UP_PLAIN="yes")
with tempfile.TemporaryDirectory() as d:
    d = os.path.realpath(d)
    os.mkdir(f"{d}/sub")
    files = {".env": ENV, "one.env": ENV, ".env.example": "OPENAI_API_KEY=\n", "plain.env": "PORT=1\nMODE=test\n", "package.json": '{"a": "process.env.PORT"}\n', ".npmrc": "save-exact=true\n"}
    files["pem.env"] = f'CERT="-----BEGIN\n{PEM}\n-----END"\n'
    for name, text in files.items():
        with open(f"{d}/{name}", "w") as f:
            f.write(text)
    subprocess.run(["git", "init", "-q", d], check=True)
    for want, group in (("block", BLOCK), ("free", FREE)):
        for line in group.strip().splitlines():
            cmd = line.replace("\\n", "\n") if "<<" in line else line
            cmd = cmd.replace("{} ;", "{} \\;")
            said = guard.why("Bash", {"command": cmd}, d)
            ran = subprocess.run(["bash", "-c", cmd], cwd=d, capture_output=True, text=True, timeout=20)
            leaks = any(s in ran.stdout + ran.stderr for s in (KEY[:8], PASS, PEM))
            if bool(said) != (want == "block") or leaks and not said or want == "block" and not leaks:
                bad += 1
                print(f"FAIL want {want}, said {said}, leaks {leaks}: {line}")
    others = [
        ("aws ssm get-parameter --name /a/b --with-decryption", True), ("aws ssm get-parameter --name /a/b --with-decryption --output json | sed 's/=.*//'", True),
        ("X=$(aws ssm get-parameter --name a --with-decryption)", True), ("aws ssm get-parameter --name /a/b", False),
        ("gh auth token", True), ("gh auth status", False), ("security find-generic-password -s x -w", True), ("security find-generic-password -s x", False),
        ("aws configure get region", False), ("aws configure get aws_secret_access_key", True), ("git show HEAD:.env", True), ("git show HEAD:a.js | grep 'process.env'", False),
        ("node /x/secrets.mjs run .env -- 'env | grep -c KEY'", False), ("node /x/secrets.mjs run .env -- 'cat one.env'", True), ("node /x/secrets.mjs keys .env", False),
        ("cat $D/.env", True), ("cat $D/.env | cut -d= -f1", False), ("cat /nowhere/.env", False), ("cp $X /nowhere/.env; cat /nowhere/.env", True), ("grep PASS $D/.env", True), ("echo 'gh auth token prints it'", False),
        ("cat 'unclosed .env", True), ("cat 'unclosed file", False), ("tofu output -json", True), ("docker exec db printenv MYSQL_PASSWORD", True), ("docker exec db printenv MYSQL_USER", False), ("docker exec db printenv", True), ("docker exec db printenv | cut -d= -f1", False),
    ]
    for cmd, want in others:
        if bool(guard.why("Bash", {"command": cmd}, d)) != want:
            bad += 1
            print(f"FAIL want {'block' if want else 'free'}: {cmd}")
    for name, want in ((".env", True), ("plain.env", False), (".env.example", False), ("package.json", False), ("none.env", False)):
        if bool(guard.why("Read", {"file_path": f"{d}/{name}"}, d)) != want:
            bad += 1
            print(f"FAIL Read {name}")
started = time.time()
for heavy in ("x '{" + '{"a":1,"b":2},' * 400 + "}'", "x " + "{a,b}" * 60, "for a in 1 2 3 4 5 6 7 8 9; do cat " + "$a" * 12 + "; done", "echo " + "$(" * 300, "grep x " + "a." * 20_000):
    guard.why("Bash", {"command": heavy}, "/tmp")
if time.time() - started > 3:
    bad += 1
    print(f"FAIL heavy commands took {time.time() - started:.1f} s")
print("all good" if not bad else f"{bad} failed")
sys.exit(bool(bad))
