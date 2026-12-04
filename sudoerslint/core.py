"""Parsing and rule evaluation for sudoers files.

Only reads local text. Does not run sudo or visudo, does not validate the
full sudoers grammar, and does not follow #include / @include directives.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

SEVERITIES = ("info", "low", "medium", "high")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

# Command tags (sudoers(5)); each one cancels its opposite.
_TAG_PAIRS = [
    ("NOPASSWD", "PASSWD"), ("NOEXEC", "EXEC"), ("SETENV", "NOSETENV"),
    ("LOG_INPUT", "NOLOG_INPUT"), ("LOG_OUTPUT", "NOLOG_OUTPUT"),
    ("MAIL", "NOMAIL"), ("FOLLOW", "NOFOLLOW"), ("INTERCEPT", "NOINTERCEPT"),
]
OPPOSITE_TAG = {}
for _a, _b in _TAG_PAIRS:
    OPPOSITE_TAG[_a] = _b
    OPPOSITE_TAG[_b] = _a
TAGS = frozenset(OPPOSITE_TAG)
DIGESTS = frozenset({"sha224", "sha256", "sha384", "sha512"})

# Principals for which "(ALL) ALL" is the expected, documented setup.
ADMIN_PRINCIPALS = frozenset({"root", "%sudo", "%wheel", "%admin"})

# Small list of programs that can start a shell or run arbitrary code when
# allowed through sudo. See https://gtfobins.github.io/ for details.
ESCAPE_RE = re.compile(
    r"^(sh|bash|dash|zsh|ksh|csh|tcsh|fish|ash|busybox|su"
    r"|vi|vim|nvim|view|ed|emacs|nano|less|more|man"
    r"|python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|lua[0-9.]*|php[0-9.]*|node"
    r"|awk|gawk|mawk|nawk|find|env|xargs|tar|zip|git)$"
)

DANGEROUS_ENV = ("LD_PRELOAD", "LD_LIBRARY_PATH")

_ALIAS_NAME = re.compile(r"^[A-Z][A-Z0-9_]*$")
_INCLUDE_RE = re.compile(r"^([#@]include(?:dir)?)\s+(\S.*)$")
_DEFAULTS_RE = re.compile(r"^Defaults([:@!>]\S+)?(?:\s+(.*))?$", re.S)
_ALIAS_RE = re.compile(r"^(User_Alias|Runas_Alias|Host_Alias|Cmnd_Alias|Cmd_Alias)\s+(.*)$", re.S)
_PARAM_RE = re.compile(r"^(!*)\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:(\+=|-=|=)\s*(.*))?$", re.S)
_OPTION_RE = re.compile(
    r"^(CWD|CHROOT|ROLE|TYPE|TIMEOUT|NOTBEFORE|NOTAFTER|APPARMOR_PROFILE|PRIVS|LIMITPRIVS)"
    r"\s*=\s*(\"[^\"]*\"|\S+)\s*"
)
_TAG_RE = re.compile(r"^([A-Z_]+)\s*:\s*")
_DIGEST_RE = re.compile(r"^(sha224|sha256|sha384|sha512)\s*:\s*[^\s,]+\s*", re.I)
_WORD_BEFORE = re.compile(r"([A-Za-z0-9_]+)\s*$")

_ALIAS_KIND = {
    "User_Alias": "user", "Runas_Alias": "runas", "Host_Alias": "host",
    "Cmnd_Alias": "cmnd", "Cmd_Alias": "cmnd",
}


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    line: int | None = None
    value: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class CommandSpec:
    command: str
    runas: str | None  # None = not given (sudo default: root)
    tags: frozenset
    negated: bool = False


@dataclass
class UserSpec:
    users: list
    hosts: list
    commands: list  # list of CommandSpec
    line: int
    text: str


@dataclass
class DefaultsEntry:
    binding: str  # "" for global, otherwise e.g. ":alice" or "!/usr/bin/less"
    name: str
    negated: bool
    op: str | None
    value: str | None
    line: int
    text: str


@dataclass
class AliasDef:
    kind: str  # user, runas, host, cmnd
    name: str
    members: list  # raw member strings
    commands: list  # CommandSpec list (cmnd aliases only)
    line: int
    text: str


@dataclass
class Include:
    directive: str
    path: str
    line: int
    text: str


@dataclass
class ParsedSudoers:
    user_specs: list = field(default_factory=list)
    defaults: list = field(default_factory=list)
    aliases: dict = field(default_factory=lambda: {"user": {}, "runas": {}, "host": {}, "cmnd": {}})
    includes: list = field(default_factory=list)
    errors: list = field(default_factory=list)  # (line, message, text)

    @property
    def has_global_defaults(self) -> bool:
        return any(d.binding == "" for d in self.defaults)

    @property
    def use_pty_global(self) -> bool | None:
        """Last global use_pty setting in this file, or None if never set."""
        value = None
        for d in self.defaults:
            if d.binding == "" and d.name == "use_pty":
                value = not d.negated
        return value


# ---------------------------------------------------------------------------
# Lexing helpers
# ---------------------------------------------------------------------------

def _is_comment(stripped: str) -> bool:
    if not stripped.startswith("#"):
        return False
    if _INCLUDE_RE.match(stripped):
        return False
    return not re.match(r"#-?\d", stripped)  # "#1000" is a numeric uid


def _logical_lines(text: str):
    """Yield (first_line_number, text) with backslash continuations joined."""
    if text.startswith("﻿"):
        text = text[1:]
    buf: list[str] = []
    start = 0
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.rstrip()
        if not buf:
            if not line.strip() or _is_comment(line.strip()):
                continue
            start = lineno
        if line.endswith("\\"):
            buf.append(line[:-1])
            continue
        buf.append(line)
        yield start, " ".join(part.strip() for part in buf).strip()
        buf = []
    if buf:
        yield start, " ".join(part.strip() for part in buf).strip()


def _top_positions(s: str):
    """Yield (index, char) for characters outside quotes, parentheses and escapes."""
    depth = 0
    in_quote = False
    escaped = False
    for i, ch in enumerate(s):
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == '"':
            in_quote = not in_quote
            continue
        if in_quote:
            continue
        if ch == "(":
            depth += 1
            continue
        if ch == ")":
            depth = max(0, depth - 1)
            continue
        if depth == 0:
            yield i, ch


def _strip_comment(s: str) -> str:
    for i, ch in _top_positions(s):
        if ch != "#":
            continue
        nxt = s[i + 1:i + 2]
        if (i == 0 or s[i - 1].isspace()) and not (nxt.isdigit() or nxt == "-"):
            return s[:i].rstrip()
    return s


def _split(s: str, sep: str) -> list[str]:
    parts, last = [], 0
    for i, ch in _top_positions(s):
        if ch == sep:
            parts.append(s[last:i])
            last = i + 1
    parts.append(s[last:])
    return parts


def _find_top(s: str, sep: str) -> int:
    for i, ch in _top_positions(s):
        if ch == sep:
            return i
    return -1


def _split_sections(s: str) -> list[str]:
    """Split on ':' separators, ignoring the ':' of tags (NOPASSWD:) and digests."""
    parts, last = [], 0
    for i, ch in _top_positions(s):
        if ch != ":":
            continue
        m = _WORD_BEFORE.search(s[last:i])
        if m and (m.group(1) in TAGS or m.group(1).lower() in DIGESTS):
            continue
        parts.append(s[last:i])
        last = i + 1
    parts.append(s[last:])
    return parts


def _words(s: str) -> list[str]:
    out, cur = [], []
    escaped = in_quote = False
    for ch in s:
        if escaped:
            cur.append(ch)
            escaped = False
            continue
        if ch == "\\":
            cur.append(ch)
            escaped = True
            continue
        if ch == '"':
            in_quote = not in_quote
            cur.append(ch)
            continue
        if ch.isspace() and not in_quote:
            if cur:
                out.append("".join(cur))
                cur = []
            continue
        cur.append(ch)
    if cur:
        out.append("".join(cur))
    return out


def _items(s: str) -> list[str]:
    return [p.strip() for p in _split(s, ",") if p.strip()]


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

def _parse_cmnd_list(s: str) -> list[CommandSpec]:
    """Parse 'Cmnd_Spec, Cmnd_Spec ...'. Runas and tags carry over to later items."""
    out = []
    runas = None
    tags: set[str] = set()
    for piece in _split(s, ","):
        p = piece.strip()
        if not p:
            continue
        if p.startswith("("):
            close = p.find(")")
            if close < 0:
                raise ValueError("unclosed Runas list '('")
            runas = p[1:close].strip()
            p = p[close + 1:].strip()
        while True:
            m = _OPTION_RE.match(p)
            if m:
                p = p[m.end():]
                continue
            m = _TAG_RE.match(p)
            if m and m.group(1) in TAGS:
                tag = m.group(1)
                tags.discard(OPPOSITE_TAG[tag])
                tags.add(tag)
                p = p[m.end():]
                continue
            m = _DIGEST_RE.match(p)
            if m:
                p = p[m.end():]
                continue
            break
        p = p.strip()
        if not p:
            continue  # e.g. one entry of a comma separated digest list
        negated = False
        while p.startswith("!"):
            negated = not negated
            p = p[1:].lstrip()
        out.append(CommandSpec(p, runas, frozenset(tags), negated))
    return out


def _parse_defaults(m: re.Match, lineno: int, text: str, cfg: ParsedSudoers) -> None:
    binding = m.group(1) or ""
    rest = (m.group(2) or "").strip()
    if not rest:
        cfg.errors.append((lineno, "Defaults line without parameters", text))
        return
    for raw in _split(rest, ","):
        param = raw.strip()
        if not param:
            continue
        pm = _PARAM_RE.match(param)
        if not pm:
            cfg.errors.append((lineno, f"unparseable Defaults parameter: {param[:60]}", text))
            continue
        bangs, name, op, value = pm.groups()
        cfg.defaults.append(DefaultsEntry(binding, name, len(bangs) % 2 == 1, op,
                                          value.strip() if value is not None else None,
                                          lineno, text))


def _parse_alias(m: re.Match, lineno: int, text: str, cfg: ParsedSudoers) -> None:
    kind = _ALIAS_KIND[m.group(1)]
    for section in _split_sections(m.group(2)):
        eq = _find_top(section, "=")
        name = section[:eq].strip() if eq >= 0 else ""
        if eq < 0 or not _ALIAS_NAME.match(name):
            cfg.errors.append((lineno, f"unparseable {m.group(1)} definition", text))
            continue
        body = section[eq + 1:]
        commands = _parse_cmnd_list(body) if kind == "cmnd" else []
        cfg.aliases[kind][name] = AliasDef(kind, name, _items(body), commands, lineno, text)


def _parse_user_spec(lineno: int, text: str, cfg: ParsedSudoers) -> None:
    sections = _split_sections(text)
    first = sections[0]
    eq = _find_top(first, "=")
    if eq < 0:
        cfg.errors.append((lineno, f"unparseable line: {text[:80]}", text))
        return
    lhs = re.sub(r"\s*,\s*", ",", first[:eq].strip())
    words = _words(lhs)
    if len(words) != 2:
        cfg.errors.append((lineno, "expected 'users hosts = commands'", text))
        return
    command_parts = [first[eq + 1:]]
    for section in sections[1:]:
        e = _find_top(section, "=")
        if e < 0:
            cfg.errors.append((lineno, "expected 'hosts = commands' after ':'", text))
            return
        command_parts.append(section[e + 1:])
    commands = []
    for part in command_parts:
        commands += _parse_cmnd_list(part)
    cfg.user_specs.append(UserSpec(_items(words[0]), _items(words[1]), commands, lineno, text))


def parse_sudoers(text: str) -> ParsedSudoers:
    cfg = ParsedSudoers()
    for lineno, line in _logical_lines(text):
        im = _INCLUDE_RE.match(line)
        if im:
            cfg.includes.append(Include(im.group(1), im.group(2).strip(), lineno, line))
            continue
        line = _strip_comment(line)
        if not line:
            continue
        try:
            dm = _DEFAULTS_RE.match(line)
            if dm:
                _parse_defaults(dm, lineno, line, cfg)
                continue
            am = _ALIAS_RE.match(line)
            if am:
                _parse_alias(am, lineno, line, cfg)
                continue
            _parse_user_spec(lineno, line, cfg)
        except ValueError as exc:
            cfg.errors.append((lineno, str(exc), line))
    return cfg


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

def _expand(items, kind: str, cfg: ParsedSudoers, seen=None) -> list[tuple[str, bool]]:
    """Expand alias names. Returns (item, negated) pairs; unknown aliases stay as is."""
    seen = set() if seen is None else seen
    out = []
    for item in items:
        neg = False
        while item.startswith("!"):
            neg = not neg
            item = item[1:].lstrip()
        alias = cfg.aliases[kind].get(item)
        if alias is not None and item not in seen:
            for sub, sub_neg in _expand(alias.members, kind, cfg, seen | {item}):
                out.append((sub, sub_neg != neg))
        else:
            out.append((item, neg))
    return out


def _command_is_all(cmd: CommandSpec, cfg: ParsedSudoers) -> bool:
    return any(c == "ALL" and not neg for c, neg in _expand([cmd.command], "cmnd", cfg))


def _runas_is_root(runas: str | None, cfg: ParsedSudoers) -> bool:
    if runas is None:
        return True  # sudo runs as root when no Runas list is given
    user_part = runas.split(":", 1)[0]
    for item, neg in _expand(_items(user_part), "runas", cfg):
        if neg:
            continue
        if item in ("ALL", "root", "#0"):
            return True
        if _ALIAS_NAME.match(item) and item not in cfg.aliases["runas"]:
            return True  # alias defined elsewhere: assume the worst
    return False


def _literal_command_checks(cmd: str, where: str, line: int, text: str) -> list[Finding]:
    out = []
    if cmd == "ALL" or _ALIAS_NAME.match(cmd):
        return out
    words = _words(cmd)
    if not words:
        return out
    path = words[0]
    if "*" in cmd:
        out.append(Finding("SUDO003", "medium",
                           f"wildcard in command '{cmd}'{where}; it may match more paths or "
                           "arguments than intended", line, text))
    elif path.endswith("/"):
        out.append(Finding("SUDO003", "medium",
                           f"directory '{path}'{where} allows every command inside it", line, text))
    base = path.rstrip("/").rsplit("/", 1)[-1]
    if ESCAPE_RE.match(base):
        out.append(Finding("SUDO004", "high",
                           f"'{base}'{where} can start a shell or run arbitrary code "
                           "(see GTFOBins); use sudoedit or a fixed wrapper script", line, text))
    return out


def audit_parsed(cfg: ParsedSudoers, assume_use_pty: bool = False) -> list[Finding]:
    """Evaluate rules. ``assume_use_pty`` suppresses the missing use_pty finding
    (for example when another scanned file sets it globally)."""
    findings: list[Finding] = []

    for line, msg, text in cfg.errors:
        findings.append(Finding("SUDO900", "info", msg, line, text))
    for inc in cfg.includes:
        findings.append(Finding("SUDO008", "info",
                                f"{inc.directive} {inc.path} is not followed; scan it separately",
                                inc.line, inc.text))

    for d in cfg.defaults:
        scope = f" (scope: Defaults{d.binding})" if d.binding else ""
        if d.name == "authenticate" and d.negated:
            findings.append(Finding("SUDO005", "high",
                                    f"!authenticate disables password prompts{scope}", d.line, d.text))
        elif d.name == "env_reset" and d.negated:
            findings.append(Finding("SUDO006", "high",
                                    f"!env_reset keeps the caller's environment{scope}", d.line, d.text))
        elif d.name == "env_keep" and not d.negated and d.op in ("=", "+=") and d.value:
            names = d.value.replace('"', " ").split()
            hit = sorted({e for e in DANGEROUS_ENV for n in names
                          if n == e or (n.endswith("*") and e.startswith(n[:-1]))})
            if hit:
                findings.append(Finding("SUDO006", "high",
                                        f"env_keep preserves {', '.join(hit)}; this allows loading "
                                        f"attacker controlled libraries{scope}", d.line, d.text))
        elif d.name == "setenv" and not d.negated:
            findings.append(Finding("SUDO006", "high",
                                    f"setenv lets the user pass any environment variable "
                                    f"(e.g. LD_PRELOAD) to the command{scope}", d.line, d.text))
        elif d.name == "use_pty" and d.negated:
            findings.append(Finding("SUDO007", "low",
                                    f"!use_pty disables the pseudo-terminal{scope}", d.line, d.text))

    if not assume_use_pty and cfg.has_global_defaults and cfg.use_pty_global is None:
        findings.append(Finding("SUDO007", "low",
                                "Defaults use_pty is not set (default only since sudo 1.9.14)"))

    for alias in cfg.aliases["cmnd"].values():
        for c in alias.commands:
            if not c.negated:
                findings += _literal_command_checks(c.command, f" in Cmnd_Alias {alias.name}",
                                                    alias.line, alias.text)

    for spec in cfg.user_specs:
        users = [u for u, neg in _expand(spec.users, "user", cfg) if not neg]
        who = ", ".join(spec.users)
        for c in spec.commands:
            if c.negated:
                continue
            if _command_is_all(c, cfg):
                root = _runas_is_root(c.runas, cfg)
                runas = c.runas if c.runas is not None else "root"
                if "NOPASSWD" in c.tags:
                    findings.append(Finding("SUDO001", "high" if root else "medium",
                                            f"{who} may run ALL commands as ({runas}) without a "
                                            "password (NOPASSWD)", spec.line, spec.text))
                elif root:
                    if "ALL" in users:
                        sev = "high"
                    elif users and all(u in ADMIN_PRINCIPALS for u in users):
                        sev = "info"
                    else:
                        sev = "medium"
                    findings.append(Finding("SUDO002", sev,
                                            f"{who} has full root privileges: ({runas}) ALL",
                                            spec.line, spec.text))
                continue
            if "SETENV" in c.tags:
                findings.append(Finding("SUDO006", "high",
                                        f"SETENV: on '{c.command}' lets {who} pass any environment "
                                        "variable (e.g. LD_PRELOAD) to the command",
                                        spec.line, spec.text))
            findings += _literal_command_checks(c.command, "", spec.line, spec.text)

    findings.sort(key=lambda f: (-SEV_RANK[f.severity], f.line or 0, f.rule))
    return findings


def audit_text(text: str, assume_use_pty: bool = False) -> list[Finding]:
    return audit_parsed(parse_sudoers(text), assume_use_pty)


def read_file(path: str | Path) -> str:
    return Path(path).read_text(encoding="utf-8-sig", errors="replace")


def audit_file(path: str | Path, assume_use_pty: bool = False) -> list[Finding]:
    return audit_text(read_file(path), assume_use_pty)
