#!/usr/bin/env python3
"""PreToolUse hook: refuse a tool call that would put a secret in the transcript.

It works out what the command would print: it reads the env file itself, runs the plain filters
of the pipe (grep, cut, sed s///, ...) on it, and blocks only when a secret value is still there.
Naming, listing, copying or loading an env file is fine. What it cannot work out, it blocks.
It stops accidents, not an attacker. Linked from ~/.claude/hooks/no-secret-print.py.
"""
import glob
import json
import os
import re
import signal
import subprocess
import sys

TOOL = f"node {os.path.join(os.path.dirname(os.path.realpath(__file__)), 'secrets.mjs')}"
HOW = (
    f"Names only: end the pipe with `| cut -d= -f1`, or `{TOOL} keys <file|/ssm/name>`. "
    f"To use the values, masked in the output: `{TOOL} run <file|/ssm/name> -- '<command using $KEY>'`. "
    f"To change the file: `{TOOL} run <file> -- '{TOOL} set KEY=VAR -KEY !KEY'`."
)

# ---- what counts as a secret

NAME = re.compile(r"KEY|TOKEN|SECRET|PASS|PWD|PW$|AUTH|CRED|SIGN|SALT|COOKIE|PRIVATE|CERT|HOOK|DSN|SEED|LICEN|LOGIN|OTP|2FA|BACKUP|_CODE$", re.I)
PLAIN = re.compile(
    r"\d{1,6}|[A-Za-z][A-Za-z ._-]{0,30}|[A-Za-z][\w.-]{0,14}|(https?://)?[\w.-]+(:\d+)?(/[\w./-]*)?|[~/.$][\w${}./ :~-]*|[\w.+-]+@[\w.-]+"
)
RANDOM = re.compile(r"(?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{16,}")
UUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
FAKE = "Zk93hfQpL2xVb8RtWm47"  # stands in for a secret in a file the hook cannot read
UNKNOWN = f"SOME_SECRET={FAKE}"


def secrets_in(text: str, env_file: bool = True) -> list[str]:
    """The secret values in a text of NAME=value lines."""
    found = []
    for line in text.splitlines():
        name, eq, value = line.partition("=")
        name = re.sub(r"^[\s#]*(export\s+)?", "", name).strip()
        if eq and len(name) <= 80 and not re.search(r"[\s\"'(]", name):
            value, _, note = value.partition(" #")
            found += RANDOM.findall(note)
            value = value.strip().strip("\"'")
            if len(value) < 4 or value.lower() in ("true", "false", "null", "none"):
                continue
            if re.fullmatch(r"\$\{?\w+\}?", value):  # another variable's name
                continue
            if name.upper().endswith("SESSION_ID") and UUID.fullmatch(value):
                continue
            if re.fullmatch(r"[/~][\w./@ -]*", value) and not RANDOM.search(value):  # KEY_FILE=/a/path, PWD
                continue
            odd = env_file and not PLAIN.fullmatch(value)
            if NAME.search(name) or odd or RANDOM.search(value) or re.search(r"://[^/\s]*:[^/\s]*@", value):
                found.append(value)
        else:
            found += [m.group() for m in RANDOM.finditer(line)]
            found += re.findall(r"\bpassword\s+(\S{4,})", line)
    return found


def shows(output: str, secrets: list[str]) -> bool:
    """True when the output holds a secret, or 8 characters of it in a row."""
    return any(s[i : i + 8] in output for s in secrets for i in range(max(1, len(s) - 7)))


# ---- files

SECRET_FILE = re.compile(
    r"(^|[/:=@{,])([\w.*?-]*)\.env([.*?{][\w.*?{},-]*)?\}?$"
    r"|\.aws/credentials$|\.netrc$|\.ssh/id_\w+$|\.npmrc$|\.zshenv$|\.zprofile$"
)
ENV_NAME = re.compile(r"\.env[^/]*$")


def is_secret_file(word: str) -> bool:
    m = SECRET_FILE.search(word[-400:])
    return bool(m) and (m.group(2) or "") not in ("process", "meta", "window", "import.meta") and not re.search(r"example|sample|template", os.path.basename(word))


def braces(word: str) -> list[str]:
    m = re.search(r"\{([^{}]*,[^{}]*)\}", word) if len(word) < 300 and word.count("{") < 4 and not re.search(r"[\s\"']", word) else None  # not JSON
    return [w for part in m.group(1).split(",") for w in braces(word[: m.start()] + part + word[m.end() :])] if m else [word]


class Shell:
    """What the hook knows at this point of the command: the folder, the variables, whether an env file was loaded."""

    def __init__(self, cwd: str | None, cmd: str = ""):
        self.cmd, self.cwd, self.vars, self.loaded = cmd, cwd, {"HOME": [os.path.expanduser("~")]}, False

    def expand(self, word: str) -> list[str]:
        m = re.search(r"\$(?:(\w+)|\{(\w+)\})", word)
        name = m and (m.group(1) or m.group(2))
        if not m or name not in self.vars or len(word) > 20_000:
            return [os.path.expanduser(w) for w in braces(word)]
        values = self.vars[name][: 40 if word.count("$") < 3 else 3 if word.count("$") < 6 else 1]
        return [w for v in values for w in self.expand(word[: m.start()] + v.replace("$", "\0") + word[m.end() :])]

    def secret_files(self, words: list[str]) -> list[str]:
        return [w for word in words for w in self.expand(word) if is_secret_file(w)]

    def read(self, path: str) -> list[tuple[str, bool]]:
        """(text, known) of each file a path stands for."""
        path = re.sub(r"^\w+=", "", path)
        if self.cwd is None and not path.startswith("/") or re.search(r"[$\0]", path):
            return [(UNKNOWN, False)]
        full = os.path.join(self.cwd or "/", path)
        files = glob.glob(full) if re.search(r"[*?\[]", full) else [full]
        out = []
        for f in files:
            try:
                if not os.path.isdir(f) and os.path.getsize(f) < 1_000_000:
                    with open(f, errors="replace") as h:
                        out.append((h.read(), True))
            except OSError:
                if self.cmd.count(os.path.basename(f)) > 1:  # not there yet: this command may make it
                    out.append((UNKNOWN, False))
        return out


# ---- shell syntax, as much as is needed to see commands, pipes, heredocs and redirects


class Stage:
    def __init__(self):
        self.words, self.subs, self.out, self.infile, self.doc = [], [], None, None, None


def closing(s: str, i: int) -> int:
    """The index of the ) that closes a ( opened just before i."""
    depth = 1
    while i < len(s):
        c = s[i]
        if c == "\\":
            i += 1
        elif c == "'":
            i = s.index("'", i + 1)
        elif c == '"':
            i = quoted(s, i + 1, [])[1]
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if not depth:
                return i
        i += 1
    raise ValueError("no )")


def quoted(s: str, i: int, subs: list[str]) -> tuple[str, int]:
    """The text of a double-quoted string from i, and the index of its closing quote."""
    text = ""
    while s[i] != '"':
        if s[i] == "\\":
            text += s[i + 1] if s[i + 1] in '"\\$`' else s[i : i + 2]
            i += 2
        elif s.startswith("$(", i):
            end = closing(s, i + 2)
            subs.append(s[i + 2 : end])
            text, i = text + "$()", end + 1
        elif s[i] == "`":
            end = s.index("`", i + 1)
            subs.append(s[i + 1 : end])
            text, i = text + "$()", end + 1
        else:
            text, i = text + s[i], i + 1
    return text, i


def parse(s: str) -> list[list[Stage]]:
    pipes, stages, stage = [], [], Stage()
    word, target, docs = None, None, []
    i = 0

    def end_word():
        nonlocal word, target
        if word is None:
            return
        if target == "doc":
            docs.append((stage, word))
        elif target == "in":
            stage.infile = word
        elif target == "out":
            stage.out = word
        elif target != "err":
            stage.words.append(word)
        word = target = None

    def end_stage(pipe: bool):
        nonlocal stage, stages
        end_word()
        if stage.words or stage.subs or stage.infile:
            stages.append(stage)
        stage = Stage()
        if not pipe:
            if stages:
                pipes.append(stages)
            stages = []

    while i < len(s):
        c = s[i]
        if c == "\\":
            if s[i + 1 : i + 2] != "\n":
                word = (word or "") + s[i + 1 : i + 2]
            i += 2
        elif c == "'":
            end = s.index("'", i + 1)
            word, i = (word or "") + s[i + 1 : end], end + 1
        elif c == '"':
            text, end = quoted(s, i + 1, stage.subs)
            word, i = (word or "") + text, end + 1
        elif s.startswith("$(", i) or s.startswith("<(", i):
            end = closing(s, i + 2)
            stage.subs.append(s[i + 2 : end])
            word, i = (word or "") + "$()", end + 1
        elif c == "`":
            end = s.index("`", i + 1)
            stage.subs.append(s[i + 1 : end])
            word, i = (word or "") + "$()", end + 1
        elif c == "#" and word is None:
            while i < len(s) and s[i] != "\n":
                i += 1
        elif c == "\n":
            end_stage(False)
            i += 1
            for owner, mark in docs:
                body = []
                while i < len(s):
                    end = s.find("\n", i) if "\n" in s[i:] else len(s)
                    line, i = s[i:end], end + 1
                    if line.strip("\t") == mark:
                        break
                    body.append(line)
                owner.doc = "\n".join(body)
            docs.clear()
        elif c in " \t":
            end_word()
            i += 1
        elif c in "<>" or (c == "&" and s[i + 1 : i + 2] == ">"):
            fd = word if word and word.isdigit() else None
            if fd:
                word = None
            end_word()
            m = re.compile(r"&>>?|<<<|<<-?|>>|>&|<&|>\||[<>]").match(s, i)
            op, i = m.group(), m.end()
            if op.startswith("<<") and op != "<<<":
                target = "doc"
            elif op in (">&", "<&") and re.match(r"\s*[\d-]", s[i:]):
                target = "err"
            else:
                target = "in" if op == "<" else "word" if op == "<<<" else "err" if fd and fd != "1" else "out"
        elif c in ";&|()":
            both = s[i : i + 2]
            end_stage(c == "|" and both != "||")
            i += 2 if both in ("&&", "||", "|&", ";;") else 1
        else:
            word, i = (word or "") + c, i + 1
    end_stage(False)
    return pipes


# ---- what one command of a pipe does with a text

READERS = set(
    "cat bat less more head tail grep egrep fgrep rg ag sed awk gawk cut tr sort uniq nl tac rev paste fold strings xxd hexdump od "
    "base64 diff comm jq yq column tee curl wget done read".split()
)
SCRIPT_FIRST = {"grep", "egrep", "fgrep", "rg", "ag", "sed", "awk", "gawk", "jq", "yq"}  # the first plain argument is a pattern, not a file
TAKES_VALUE = {"cut": "dfcb", "head": "nc", "tail": "nc", "sort": "kt", "grep": "eABCm", "egrep": "eABCm", "fgrep": "eABCm", "rg": "egABCmtT", "awk": "Fv", "gawk": "Fv", "sed": "e"}
SED_OK = re.compile(r"\d*,?[\d$]*[pd]|s([/#|,:])((?!\1).)*\1((?!\1).)*\1[gpI\d]*")
AWK_OK = re.compile(r"(/[^/]*/)?\s*\{\s*print[\w$,\"\s:.=-]*\}")


def arguments(words: list[str]) -> tuple[list[str], list[str]]:
    """(options and pattern, files) of a filter command."""
    cmd, opts, files = words[0], [], []
    pattern = cmd not in SCRIPT_FIRST
    i = 1
    while i < len(words):
        w = words[i]
        if w.startswith("-") and len(w) > 1:
            opts.append(w)
            if not w.startswith("--") and w[-1] in TAKES_VALUE.get(cmd, "") and (len(w) == 2 or cmd in ("grep", "egrep", "rg")):
                opts.append(words[i + 1] if i + 1 < len(words) else "")
                pattern = pattern or w[-1] == "e"
                i += 1
            elif w in ("--glob", "--type", "--max-count") and i + 1 < len(words):
                opts.append(words[i + 1])
                i += 1
        elif not pattern:
            opts.append(w)
            pattern = True
        elif cmd == "tr":
            opts.append(w)
        else:
            files.append(w)
        i += 1
    return opts, files


def run_filter(words: list[str], text: str, known: bool) -> str:
    """The text after this command. A command the hook does not know gives the text back whole."""
    cmd = os.path.basename(words[0])
    if cmd in ("pbcopy", "true", ":"):
        return ""
    opts, _ = arguments([cmd, *words[1:]])
    if cmd == "cat":
        return text
    if cmd in ("grep", "egrep", "fgrep", "rg"):
        kept = ["-E"] if cmd in ("egrep", "rg") else ["-F"] if cmd == "fgrep" else []
        for o in opts:
            if o.startswith("--"):
                if not re.match(r"--(include|exclude|exclude-dir|color|no-filename|hidden|no-ignore)\b", o):
                    return text
            elif re.fullmatch(r"-[A-Za-z]+", o):
                if set(o[1:]) & set("ABCgtTmPf"):
                    return text
                left = re.sub("[rRnhHsINa]", "", o)
                kept += [left] if len(left) > 1 else []
            else:
                kept.append(o)
        if any(re.fullmatch(r"-\w*[qlL]\w*", o) for o in kept):
            return ""
        args = ["grep", *kept]
    elif cmd in ("cut", "tr", "wc", "head", "tail", "uniq", "sort"):
        if cmd == "sort" and any(o.startswith(("-o", "--")) for o in opts) or cmd == "tail" and any("f" in o.lower() for o in opts):
            return text
        args = [cmd, *opts]
    elif cmd == "sed":
        if any(re.match(r"-i|--in-place", o) for o in opts):
            return ""
        if not all(o in ("-n", "-E", "-r", "-e", "-nE", "-En") or SED_OK.fullmatch(o) for o in opts):
            return text
        args = ["sed", *opts]
    elif cmd in ("awk", "gawk"):
        if not opts or not AWK_OK.fullmatch(opts[-1].strip()) or not all(re.fullmatch(r"-F.*|[=:,|]", o) for o in opts[:-1]):
            return text
        args = ["awk", *opts]
    else:
        return text
    try:
        p = subprocess.run(args, input=text, capture_output=True, text=True, timeout=2)
    except (OSError, subprocess.SubprocessError, ValueError):
        return text
    if p.returncode > 1 or p.returncode and args[0] != "grep":
        return text
    # a pattern that misses the stand-in says nothing about the real file
    return text if not known and args[0] == "grep" and not p.stdout.strip() else p.stdout


# ---- code given to python, node and the like

LOADS = re.compile(r"dotenv|loadEnvFile|load_dotenv|--env-file")
OPENS = r"(?:\bopen|readFile(?:Sync)?|read_text|read_bytes|Path)\s*\("
ENV_LITERAL = re.compile(r"""(['"`])((?:(?!\1)[^\s])*\.env(?:\.[\w-]+)?)\1""")
DUMPS = re.compile(r"(?:console\.\w+|print|stringify)\(\s*(?:process\.env|(?:dict\()?os\.environ\)?)\s*[,)]")
PRINTS_VAR = re.compile(r"(?:console\.\w+|print)\([^;\n]*?(!!|Boolean\(|bool\(|len\()?(?:process\.env\.|environ(?:\.get\(|\[)['\"]|getenv\(['\"])(\w+)(?!['\"\])]*\s*(?:\?|\.length|is\b|\w))")


def code_reason(code: str, sh: Shell) -> str | None:
    if DUMPS.search(code):
        return "the whole environment"
    for m in PRINTS_VAR.finditer(code):
        if NAME.search(m.group(2)) and not m.group(1):
            return f"a secret ({m.group(2)})"
    if not re.search(r"print|console\.|stdout", code):
        return None
    held: dict[str, str] = {}  # variables that hold the path of an env file
    for line in code.splitlines():
        if LOADS.search(line):
            continue
        paths = [m.group(2) for m in ENV_LITERAL.finditer(line) if is_secret_file(m.group(2))]
        used = [held[v] for v in held if re.search(OPENS + r"[^)]*\b" + v + r"\b|\b" + v + r"\.read_", line)]
        if paths and re.search(OPENS, line):
            used += paths
        if used and not re.search(r"""open\([^)]*,\s*['"][wax]|writeFile|appendFile""", line):
            for path in used:
                for text, _ in sh.read(os.path.expanduser(path)):
                    if secrets_in(text):
                        return f"an env file ({path})"
        path = paths[0] if paths else next((held[v] for v in held if re.search(rf"\b{v}\b", line)), None)
        if path:
            for v in re.findall(r"(?:^|[\s;(])(?:const |let |var )?(\w+)\s*=(?!=)|\bfor (\w+) (?:in|of)\b", line):
                held[v[0] or v[1]] = path
    return None


# ---- the verdict on a whole command

ALWAYS = [
    (re.compile(r"aws\b.*--with-decryption"), "decrypted SSM"),
    (re.compile(r"aws\s+configure\s+(export-credentials|get\s.*(key|secret|token))"), "AWS keys"),
    (re.compile(r"aws\s+secretsmanager\s+get-secret-value"), "a secret"),
    (re.compile(r"gh\s+auth\s+token"), "a GitHub token"),
    (re.compile(r"security\s+find-(generic|internet)-password\b.*\s-[wg]\b"), "a keychain password"),
    (re.compile(r"(tofu|terraform)\b.*\boutput\b.*\s-(raw|json)\b"), "raw infra outputs"),
]
KEYWORDS = {"do", "then", "else", "elif", "if", "while", "until", "!", "{", "}", "time"}
WRAPPERS = {"nohup", "command", "exec", "sudo", "nice", "timeout", "gtimeout", "taskpolicy", "caffeinate", "env", "xargs"}
SHELLS = {"sh", "bash", "zsh", "eval"}
CODE = re.compile(r"(python[\d.]*|node|deno|bun|ruby|perl|tsx)$")


def command_of(words: list[str], sh: Shell) -> tuple[list[str], bool]:
    """The words from the real command on, and whether xargs feeds it. Notes variables on the way."""
    fed = False
    words = list(words)
    while words:
        w = words[0]
        m = re.match(r"(\w+)=(.*)", w, re.S)
        if m:
            sh.vars[m.group(1)] = sh.expand(m.group(2)) if m.group(2) else [""]
        elif w in ("export", "local", "declare", "readonly") and len(words) > 1:
            pass
        elif w in WRAPPERS:
            fed = fed or w == "xargs"
            rest = words[1:]
            while rest and (rest[0].startswith("-") or re.fullmatch(r"[\d.]+[smhG]?", rest[0]) or (w == "env" and "=" in rest[0])):
                rest = rest[1:]
            if w == "env" and not rest:
                return ["env"], fed
            words = rest
            continue
        elif w not in KEYWORDS:
            break
        words = words[1:]
    if words[:2] == ["peers", "slot"] and "--" in words:
        return command_of(words[words.index("--") + 1 :], sh)[0], fed
    return words, fed


def judge(cmd: str, sh: Shell, masked: bool = False, prints: bool = True) -> str | None:
    """Why this command would print a secret, or None. masked: `secrets.mjs run` hides the values it gave."""
    for pipe in parse(cmd):
        text, known, secrets, reason = None, True, [], None

        def add(more: str, sure: bool, why: str, env_file: bool = True):
            nonlocal text, known, reason
            new = secrets_in(more, env_file)
            if new:
                secrets.extend(new)
                reason = reason or why
            text, known = (text or "") + more + "\n", known and sure

        named: list[str] = []  # secret files named so far in this pipe, for xargs
        for stage in pipe:
            for sub in stage.subs:
                found = judge(sub, sh, masked, prints and not set(stage.words[:3]) & {"[", "[[", "test"})
                if found:
                    return found
            words, fed = command_of(stage.words, sh)
            if words[:1] == ["for"] and "in" in words[:3]:
                sh.vars[words[1]] = [w for x in words[3:] for w in sh.expand(x)] or [""]
                continue
            if words:
                words[0] = sh.expand(words[0])[0]
            name = os.path.basename(words[0]) if words else ""
            line = " ".join([name, *words[1:]])
            here = sh.secret_files(words[1:])
            named += here

            if name in SHELLS:
                inner = next((x.doc for x in pipe if x.doc), None) if name != "eval" and "-c" not in words else None
                script = next((w for w in words[1:] if not w.startswith("-")), None) if inner is None else inner
                found = judge(script, sh, masked, prints) if script and (inner or name == "eval" or "-c" in words) else None
                if found:
                    return found
            elif name == "cd":
                to = sh.expand(words[1])[0] if len(words) > 1 else "~"
                sh.cwd = None if re.search(r"[$\0]", to) else os.path.join(sh.cwd or "/", to) if sh.cwd or to.startswith("/") else None
            elif name in (".", "source"):
                sh.loaded = sh.loaded or bool(here)
            elif name == "node" and len(words) > 2 and words[2] in ("run", "keys") and re.search(r"secrets\.mjs|^\$", sh.expand(words[1])[0]):
                if words[2] == "run" and "--" in words:
                    found = judge(" ".join(words[words.index("--") + 1 :]), sh, True, prints)
                    if found:
                        return found
            elif CODE.match(name):
                flags = [i for i, w in enumerate(words) if w in ("-c", "-e", "-p", "-pe", "--eval", "--print")]
                code = words[flags[0] + 1] if flags and flags[0] + 1 < len(words) else stage.doc
                found = code_reason(code, sh) if code else None
                if found:
                    return found
            elif name in ("echo", "printf") and not masked:
                for var in re.findall(r"\$\{?(\w+)\}?(?![:#])", " ".join(words[1:])):
                    if sh.loaded and NAME.search(var) and var not in sh.vars:
                        return f"a secret (${var})"
            elif name == "set" and "-x" in words and sh.loaded:
                return "the values of a loaded env file"

            if name == "env" and len(words) == 1 and not masked:
                add("\n".join(f"{k}={v}" for k, v in os.environ.items()), True, "the whole environment", False)
            elif "printenv" in words[:5] and not masked:
                asked = words[words.index("printenv") + 1 :]
                full = "\n".join(f"{k}={v}" for k, v in os.environ.items() if not asked or k in asked)
                if any("$" in a or NAME.search(a) for a in asked) or not asked and name != "printenv":  # a container's own
                    full = UNKNOWN
                add(full, bool(full != UNKNOWN), "the environment", False)
            elif any(rule.match(line) for rule, _ in ALWAYS):
                add(FAKE, False, next(what for rule, what in ALWAYS if rule.match(line)))
            elif name == "find" and any(w in ("-exec", "-execdir") for w in words) and here:
                if set(words) & READERS:
                    add(UNKNOWN, False, f"an env file ({here[0]})")
            elif name in READERS or fed or name == "git" and set(words[1:4]) & {"show", "diff", "cat-file", "grep", "blame"} or line.startswith("gh api"):
                opts, files = arguments([name, *words[1:]])
                globs = [o for o in opts if not o.lstrip("-").startswith("!") and re.search(r"^--(include|glob)=|^[*.]", o)] if name in ("grep", "rg") else []
                paths = sh.secret_files([*files, *([stage.infile] if stage.infile else [])])
                if fed and name in READERS:
                    paths += named
                paths += [f"${g}" for g in globs if is_secret_file(re.sub(r"^--\w+=", "", g))]
                for path in dict.fromkeys(paths):
                    remote = name in ("git", "curl", "wget", "gh")
                    for got, sure in [(UNKNOWN, False)] if remote else sh.read(path):
                        what = "an env file" if ENV_NAME.search(path) else "a key file"
                        add(got, sure, f"{what} ({path.lstrip('$')})", bool(ENV_NAME.search(path)))
                if text is not None:
                    text = run_filter([name, *words[1:]], text, known)
            elif text is not None:
                text = run_filter(words, text, known) if words else text
            if stage.out and stage.out not in ("/dev/stdout", "/dev/stderr", "/dev/tty"):
                text = None
        if prints and text and shows(text, secrets):
            return reason
    return None


# The old rule, for a command this file cannot parse.
STRICT = re.compile(
    r"--with-decryption|\bprintenv\b|(^|[;&|(]\s*)env\s*($|[;&|)])|\bgh\s+auth\s+token\b|\bget-secret-value\b"
    r"|\bsecurity\s+find-\w+-password\b.*\s-[wg]\b|\.aws/credentials|\.netrc\b|\.ssh/id_|(?<!process)(?<!meta)(?<!\w)\.env\b|\b(cat|grep)\b.*\w\.env\b"
)


def late(*_):
    raise ValueError("too slow")


def why(tool: str, args: dict, cwd: str | None) -> str | None:
    if tool == "Bash":
        cmd = args.get("command", "")
        signal.signal(signal.SIGALRM, late)
        signal.alarm(4)
        try:
            return judge(cmd, Shell(cwd, cmd))
        except (ValueError, IndexError, RecursionError, re.error):
            return "a secret (the hook cannot read this command)" if STRICT.search(cmd) else None
        finally:
            signal.alarm(0)
    sh = Shell(cwd or os.getcwd())
    path = args.get("file_path") or args.get("path") or ""
    for f in sh.secret_files([path]):
        if any(known and secrets_in(text, bool(ENV_NAME.search(f))) for text, known in sh.read(f)):
            return f"a secrets file ({path})"
    return None


def main() -> None:
    event = json.load(sys.stdin)
    reason = why(event.get("tool_name", ""), event.get("tool_input") or {}, event.get("cwd") or os.getcwd())
    if reason:
        out = {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": f"Blocked: this could print {reason}. {HOW}"}
        json.dump({"hookSpecificOutput": out}, sys.stdout)


if __name__ == "__main__":
    main()
