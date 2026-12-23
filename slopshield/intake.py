"""Stage 1: turn a report into structured facts and a list of checkable claims."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from .models import Claim, ClaimKind, LineRef, ParsedReport, Poc, PocKind, TraceFrame
from .symbols import EXTENSIONS, called_functions, has_main
from .vulnclass import classify

SOURCE_EXT = "|".join(
    sorted({e[1:] for e in EXTENSIONS} | {"S", "y", "l", "m4", "in", "ac", "am", "md", "rst", "txt",
                                          "cmake", "yml", "yaml", "toml", "json", "pl", "sh", "rb",
                                          "php", "cs", "kt", "swift"}, key=len, reverse=True)
)  # fmt: skip
_PATH = rf"(?:[\w.+@-]+/)*[\w+@-][\w.+@-]*\.(?:{SOURCE_EXT})(?![\w/])"
FILE_RE = re.compile(rf"(?<![\w/.-])/?({_PATH})")
LINE_PATTERNS = (
    re.compile(rf"({_PATH})[`'\"*]*(?::|#L|, ?|\s+(?:at|on|around|near)\s+|\s*\(?\s*)"
               r"(?:lines?\s*[:#~]?\s*)(\d{1,6})(?:\s*(?:-|–|to)\s*L?(\d{1,6}))?", re.I),
    re.compile(rf"({_PATH})(?::|#L)(\d{{1,6}})(?:-L?(\d{{1,6}}))?"),
    re.compile(rf"lines?\s*[:#~]?\s*(\d{{1,6}})(?:\s*(?:-|–|to)\s*(\d{{1,6}}))?\s*"
               rf"(?:of|in)\s+(?:the\s+)?(?:file\s+)?[`'\"*]*({_PATH})", re.I),
)  # fmt: skip
BLOB_URL = re.compile(
    r"https?://github\.com/[\w.-]+/[\w.-]+/(?:blob|blame|tree)/([\w.-]+)/([^\s#)>\]\"']+)"
    r"(?:#L(\d+)(?:-L(\d+))?)?"
)
COMMIT_URL = re.compile(r"https?://github\.com/[\w.-]+/[\w.-]+/commit/([0-9a-f]{7,40})")
URL_RE = re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s<>)\]`\"']+", re.I)
CODE_CALL = re.compile(r"`([A-Za-z_]\w*(?:(?:::|\.|->)[A-Za-z_]\w*)*)\s*\([^`]*\)`")
BARE_CALL = re.compile(r"(?<![\w.>:`-])([A-Za-z_]\w*(?:(?:::|\.|->)[A-Za-z_]\w*)*)\(\)")
NAMED = re.compile(
    r"\b(?:function|method|routine|macro)\s+(?:called\s+|named\s+)?[`'\"]?([A-Za-z_]\w{2,})[`'\"]?"
    r"|\b([A-Za-z]+_\w+)\s+(?:function|method|routine|macro)\b"
)
# A bare word after "function" is a name only if it is written like one: "the function would" is not.
_CODE_NAME = re.compile(r"_|\d|[a-z][A-Z]")
_STANDARD_TYPES = re.compile(r"(u?int(ptr|max|\d+(_least\d+|_fast\d+)?)?|s?size|time|off|ptrdiff|wchar|"
                             r"pid|mode|socklen|sa_family)_t")  # fmt: skip
INLINE = re.compile(r"(?<!`)`([^`\n]+)`(?!`)")
CONSTANT = re.compile(r"(?<![\w.-])([A-Z][A-Z0-9]*_[A-Z0-9_]+)(?!\w)")
FLAG = re.compile(r"(?<![\w-])(--[a-z][a-z0-9]*(?:-[a-z0-9.]+)*)")
CWE_RE = re.compile(r"\bCWE[-: ]?(\d{1,5})\b", re.I)
COMMIT_RE = re.compile(
    r"(?i)\b(?:commit|revision|rev|sha|hash|HEAD at|at)[:\s`(]+([0-9a-f]{7,40})\b"
)
VERSION_RE = re.compile(r"(?<![\w.:/-])v?(\d{1,4}\.\d{1,4}(?:\.\d{1,4})?)(?![\w:/]|\.\d)")
FRAME_RE = re.compile(
    r"#\d+\s+0x[0-9a-f]+\s+in\s+([\w:~<>]+)(?:\([^)]*\))?\s+(\S+?):(\d+)(?::\d+)?", re.I
)
HEADING = re.compile(r"^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$|^\s*\*\*([^*]{2,60})\*\*:?\s*$")
UNDERLINE = re.compile(r"^(=+|-+)\s*$")

LIBRARY_FUNCTIONS = frozenset(
    [
        "abort",
        "accept",
        "alloca",
        "assert",
        "atof",
        "atoi",
        "atol",
        "bcopy",
        "bind",
        "calloc",
        "close",
        "connect",
        "execl",
        "execve",
        "exit",
        "fclose",
        "fgets",
        "fopen",
        "fprintf",
        "fputs",
        "fread",
        "free",
        "fscanf",
        "fwrite",
        "getenv",
        "gets",
        "htons",
        "inet_ntop",
        "inet_pton",
        "ioctl",
        "isalnum",
        "isalpha",
        "isdigit",
        "isspace",
        "listen",
        "longjmp",
        "lseek",
        "main",
        "malloc",
        "memchr",
        "memcmp",
        "memcpy",
        "memmove",
        "memset",
        "mmap",
        "munmap",
        "ntohl",
        "ntohs",
        "open",
        "perror",
        "poll",
        "popen",
        "printf",
        "putchar",
        "puts",
        "qsort",
        "raise",
        "rand",
        "read",
        "realloc",
        "recv",
        "select",
        "send",
        "setjmp",
        "setsockopt",
        "signal",
        "sizeof",
        "sleep",
        "snprintf",
        "socket",
        "sprintf",
        "sscanf",
        "stat",
        "strcasecmp",
        "strcat",
        "strchr",
        "strcmp",
        "strcpy",
        "strcspn",
        "strdup",
        "strerror",
        "strlcat",
        "strlcpy",
        "strlen",
        "strncasecmp",
        "strncat",
        "strncmp",
        "strncpy",
        "strndup",
        "strnlen",
        "strpbrk",
        "strrchr",
        "strsep",
        "strspn",
        "strstr",
        "strtod",
        "strtok",
        "strtol",
        "strtoll",
        "strtoul",
        "strtoull",
        "system",
        "time",
        "tolower",
        "toupper",
        "unlink",
        "usleep",
        "vfprintf",
        "vprintf",
        "vsnprintf",
        "vsprintf",
        "write",
        "abs",
        "all",
        "any",
        "bool",
        "bytearray",
        "bytes",
        "callable",
        "chr",
        "classmethod",
        "dict",
        "dir",
        "enumerate",
        "eval",
        "exec",
        "filter",
        "float",
        "format",
        "frozenset",
        "getattr",
        "globals",
        "hasattr",
        "hash",
        "hex",
        "id",
        "input",
        "int",
        "isinstance",
        "issubclass",
        "iter",
        "len",
        "list",
        "locals",
        "map",
        "max",
        "min",
        "next",
        "object",
        "ord",
        "pow",
        "print",
        "property",
        "range",
        "repr",
        "reversed",
        "round",
        "set",
        "setattr",
        "slice",
        "sorted",
        "staticmethod",
        "str",
        "sum",
        "super",
        "tuple",
        "type",
        "vars",
        "zip",
        "require",
        "fetch",
        "alert",
        "setTimeout",
        "parseInt",
        "parseFloat",
    ]
)
_NOT_SYMBOLS = frozenset(
    [
        "that",
        "this",
        "which",
        "with",
        "when",
        "where",
        "and",
        "the",
        "for",
        "from",
        "into",
        "call",
        "calls",
        "called",
        "name",
        "names",
        "pointer",
        "body",
        "definition",
        "returns",
        "itself",
        "does",
        "fails",
        "reads",
        "writes",
        "uses",
        "takes",
        "also",
        "will",
        "can",
        "should",
        "may",
        "is",
        "was",
        "has",
        "not",
        "only",
        "then",
        "parameter",
        "argument",
        "signature",
        "declaration",
        "implementation",
    ]
)
_ENV_CONSTANTS = re.compile(
    r"^(LD_|ASAN_|UBSAN_|LSAN_|MSAN_|TSAN_|DYLD_|LC_|XDG_|CVE_|CWE_|SIG_|PATH_|CXX?FLAGS)"
)
_POC_FILE = re.compile(
    r"(?i)(^|[/_.-])(poc|exploit|repro\w*|crash\w*|harness|payload|trigger|evil|attack\w*|malicious"
    r"|proof\w*)[\w.-]*$"
)
_POC_HEADING = re.compile(
    r"(?i)\bpoc\b|proof[- ]of[- ]concept|reproduc|steps|exploit|trigger|demonstrat|test case|\brun\b"
)
_ADVICE = re.compile(
    r"(?i)^\W*(\d+\W+)?((suggested|recommended|proposed|possible|potential) )?"
    r"(recommend\w*|fix(es)?|mitigation\w*|remediation|solution|patch|references?)(\W+\w+){0,2}\W*$"
)
_TOOLCHAIN = re.compile(
    r"^\s*(?:\$\s+|#\s+)?(?:sudo\s+)?(?:\w+=\S+\s+)*(gcc|g\+\+|clang(?:\+\+)?|cc|c\+\+|cmake|make|"
    r"ninja|meson|\./configure|(?:\./)?(?:buildconf|autogen\.sh|bootstrap)|autoreconf|valgrind|gdb|"
    r"git|apt(?:-get)?|brew|dnf|yum|pip3?|npm|yarn|cargo|go|docker|wget|tar|mkdir|cd|export)\b"
)
_BEHAVIOR = re.compile(
    r"(?i)\b(overflow\w*|overrun|over-?read|out[- ]of[- ]bounds|use[- ]after[- ]free|dereferenc\w+|"
    r"double[- ]free|crash\w*|leak\w*|bypass\w*|inject\w*|corrupt\w*|hang\w*|exhaust\w*|"
    r"arbitrary|without (?:any |proper |sufficient )?(?:bounds|length|size|valid\w+|check\w*|"
    r"sanit\w+)|does ?n[o']t (?:check|validate|verify|limit|escape)|fails? to|attacker|"
    r"unauthenticated|remote code|execut\w+ code|disclos\w+|smuggl\w+|traversal)\b"
)
_LANGS: dict[str, PocKind] = {
    "c": PocKind.C, "cpp": PocKind.CPP, "c++": PocKind.CPP, "cc": PocKind.CPP,
    "python": PocKind.PYTHON, "py": PocKind.PYTHON, "python3": PocKind.PYTHON,
    "js": PocKind.JAVASCRIPT, "javascript": PocKind.JAVASCRIPT, "node": PocKind.JAVASCRIPT,
    "go": PocKind.GO, "golang": PocKind.GO, "rust": PocKind.RUST, "rs": PocKind.RUST,
    "java": PocKind.JAVA, "sh": PocKind.SHELL, "bash": PocKind.SHELL, "shell": PocKind.SHELL,
    "console": PocKind.SHELL, "zsh": PocKind.SHELL, "shell-session": PocKind.SHELL,
}  # fmt: skip
_POC_NAMES: dict[PocKind, str] = {
    PocKind.C: "poc.c", PocKind.CPP: "poc.cpp", PocKind.PYTHON: "poc.py",
    PocKind.JAVASCRIPT: "poc.js", PocKind.GO: "poc.go", PocKind.RUST: "poc.rs",
    PocKind.JAVA: "Poc.java", PocKind.SHELL: "poc.sh",
}  # fmt: skip


@dataclass
class Block:
    lang: str
    content: str
    heading: str
    kind: str = "other"  # poc, fragment, trace, quoted, output, other
    poc_kind: PocKind | None = None


def _unique(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))


def words(text: str) -> list[str]:
    return re.findall(r"\S+", text)


def truncate_words(text: str, limit: int) -> str:
    parts = words(text)
    return " ".join(parts) if len(parts) <= limit else " ".join(parts[:limit]) + " …"


def split_blocks(text: str) -> tuple[str, list[Block]]:
    """Separate prose from fenced and indented code. Prose keeps its line structure."""
    prose: list[str] = []
    blocks: list[Block] = []
    heading = ""
    fence: str | None = None
    lang = ""
    buffer: list[str] = []
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        line = lines[index]
        stripped = line.strip()
        if fence is not None:
            if stripped.startswith(fence) and not stripped.strip(fence[0]):
                blocks.append(Block(lang, "\n".join(buffer), heading))
                fence, buffer = None, []
            else:
                buffer.append(line)
        elif match := re.match(r"\s*(`{3,}|~{3,})\s*([\w+#.-]*)", line):
            fence, lang = match.group(1), match.group(2).lower()
        elif (line.startswith(("    ", "\t"))) and (not prose or not prose[-1].strip()):
            chunk: list[str] = []
            while index < len(lines) and (
                lines[index].startswith(("    ", "\t")) or not lines[index].strip()
            ):
                chunk.append(lines[index][1 if lines[index].startswith("\t") else 4 :])
                index += 1
            while chunk and not chunk[-1].strip():
                chunk.pop()
            blocks.append(Block("", "\n".join(chunk), heading))
            prose.append("")
            continue
        else:
            found = HEADING.match(line)
            if found:
                heading = found.group(2) or found.group(3) or ""
            elif UNDERLINE.match(line) and prose and prose[-1].strip():
                heading = prose[-1].strip()
            prose.append(line)
        index += 1
    if fence is not None and buffer:
        blocks.append(Block(lang, "\n".join(buffer), heading))
    return "\n".join(prose), blocks


def _guess_kind(block: Block) -> PocKind | None:
    if block.lang in _LANGS:
        return _LANGS[block.lang]
    body = block.content
    if re.search(r"^\s*#\s*include\s*[<\"]", body, re.M):
        return PocKind.C
    if re.match(r"#!.*\bpython", body) or re.search(
        r"^(import \w+|from \w[\w.]* import )", body, re.M
    ):
        return PocKind.PYTHON
    if re.match(r"#!.*\b(ba|z)?sh\b", body) or re.search(r"^\$ \S", body, re.M):
        return PocKind.SHELL
    return None


def classify_block(block: Block) -> None:
    body = block.content
    has_trace = "AddressSanitizer" in body or "runtime error:" in body or FRAME_RE.search(body)
    if has_trace and not re.search(r"^\s*#\s*include\b", body, re.M):
        block.kind = "trace"
        return
    kind = _guess_kind(block)
    under_poc = bool(_POC_HEADING.search(block.heading))
    if kind in (PocKind.C, PocKind.CPP):
        if has_main("cpp" if kind is PocKind.CPP else "c", body.encode()):
            block.kind, block.poc_kind = "poc", kind
        elif under_poc:
            block.kind, block.poc_kind = "fragment", kind
        else:
            block.kind = "quoted"
    elif kind is PocKind.SHELL:
        block.kind, block.poc_kind = "poc", kind
    elif kind is PocKind.PYTHON:
        runnable = re.search(r"^(import|from)\s", body, re.M) and not body.startswith((" ", "\t"))
        block.kind = (
            "poc"
            if runnable and (under_poc or not body.lstrip().startswith("def "))
            else ("fragment" if under_poc else "quoted")
        )
        block.poc_kind = kind if block.kind != "quoted" else None
    elif kind is not None:
        block.kind, block.poc_kind = ("poc", kind) if under_poc else ("quoted", None)
    elif not block.lang and re.search(r"[;{}]\s*$", body, re.M):
        block.kind = "quoted"
    elif not block.lang and under_poc and _looks_like_commands(body):
        block.kind, block.poc_kind = "poc", PocKind.SHELL


def _looks_like_commands(body: str) -> bool:
    lines = [ln for ln in body.splitlines() if ln.strip()]
    return bool(lines) and bool(
        _TOOLCHAIN.match(lines[0])
        or re.match(r"\s*(\./|curl |python3? |node |echo |printf )", lines[0])
    )


def _strip_urls(text: str) -> str:
    return URL_RE.sub(" ", text)


def _summary_paragraph(prose: str, limit: int) -> bool:
    """Does the report open with a short plain-language paragraph?"""
    paragraph: list[str] = []
    for line in prose.splitlines():
        stripped = line.strip()
        if not stripped:
            if paragraph:
                break
            continue
        if HEADING.match(line) or UNDERLINE.match(line):
            if UNDERLINE.match(line):
                paragraph.clear()  # the line above was a title
                continue
            if paragraph:
                break
            if (
                re.search(r"(?i)summary|title|report|description|overview", stripped)
                or not paragraph
            ):
                continue
        if re.match(r"([-*+]|\d+[.)])\s|\||>", stripped):
            return False
        paragraph.append(stripped)
    text = " ".join(paragraph)
    if re.match(r"^\**[A-Z][\w /-]{1,30}\**:", text):
        return False
    return 8 <= len(words(text)) <= limit


def _sections(prose: str) -> dict[str, str]:
    result: dict[str, str] = {}
    name = ""
    for line in prose.splitlines():
        match = HEADING.match(line)
        if match:
            name = (match.group(2) or match.group(3) or "").lower()
        elif not UNDERLINE.match(line):
            result[name] = result.get(name, "") + line + "\n"
    return result


def described_text(text: str) -> str:
    """The report's prose without its advice on how to fix the bug."""
    return _without_advice(split_blocks(text.replace("\r\n", "\n"))[0])


def _without_advice(prose: str) -> str:
    kept: list[str] = []
    skipping = False
    titled = False
    for line in prose.splitlines():
        match = HEADING.match(line)
        if match and not titled:
            titled = True  # the first heading is the title, whatever it says
        elif match:
            skipping = bool(_ADVICE.search(match.group(2) or match.group(3) or ""))
        if not skipping:
            kept.append(line)
    return "\n".join(kept)


_VERSION_LINE = re.compile(
    r"(?i)^\W*(?:(?:affected|vulnerable|tested|\w+)\W+){0,2}versions?(?:\s+affected)?\W*[:=|]"
)
_VERSION_HEADING = re.compile(r"(?i)^\W*(?:affected|vulnerable|tested)\W+versions?\W*$")
_OTHER_SOFTWARE = re.compile(
    r"cvss|http/?|tls|ssl|ubuntu|debian|fedora|macos|windows|kernel|linux|gcc|clang|python|glibc|"
    r"openssl|node|java|score|cmake|docker|alpine|android|ios|zlib|sqlite|perl|ruby|php|xcode"
)


def _versions(prose: str, project: str | None) -> list[str]:
    """Versions of the project. The word before a number decides whose version it is."""
    found: list[str] = []
    accept = {
        "version", "versions", "v", "release", "releases", "tag", "to", "through", "and", "including",
        "before", "after", "since", "until", "up", "from", "in", "<=", "<", ">=", ">", "=", "==", "-",
        "–", "affected", "affects", "on", "tested", "latest", "master", "or", "than",
    }  # fmt: skip
    names: set[str] = set()
    if project:
        # A repository is often called after its product with something added: cfgline-test.
        stem = re.split(r"[-_.]", project.lower())[0]
        names = {project.lower(), *([stem] if len(stem) > 2 else [])}
        accept |= names | {f"lib{n}" for n in names}
    clean = _strip_urls(prose)
    for match in VERSION_RE.finditer(clean):
        start = clean.rfind("\n", 0, match.start()) + 1
        before = clean[start : match.start()].rstrip("`'\"*( :,")
        tail = before.split()
        previous = tail[-1].strip("`'\"*():,").lower() if tail else ""
        # A line break may separate "TLS" from "1.3".
        wrapped = clean[max(0, match.start() - 60) : match.start()].split()
        near = " ".join(tail[-4:] or wrapped[-1:]).lower()
        if _OTHER_SOFTWARE.search(near) and previous not in names:
            continue
        # "Affected versions: cfgline 4.7.1" names a version whatever the repository is called.
        above = clean[:start].rstrip().rsplit("\n", 1)[-1]
        labelled = (_VERSION_LINE.match(before + ":") or _VERSION_HEADING.match(above)) and len(
            re.sub(r"(?i)^.*?versions?\W*", "", before).split()
        ) <= 2
        if (
            previous in accept
            or match.group(0).startswith("v")
            or labelled
            or (not tail and "." in match[1])
        ):
            found.append(match.group(1))
    return _unique(found)


def _join_names(name: str) -> str:
    return re.split(r"::|->|\.", name)[-1]


def parse_report(
    text: str,
    *,
    title: str | None = None,
    project: str | None = None,
    summary_max_words: int = 120,
    source: str = "cli",
    source_id: str | None = None,
    source_url: str | None = None,
    reporter: str | None = None,
) -> ParsedReport:
    """Parse markdown, plain text or a GitHub advisory JSON document."""
    stripped = text.lstrip("\ufeff \t\r\n")
    if stripped.startswith("{"):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError:
            data = None
        if isinstance(data, dict) and ("description" in data or "summary" in data):
            return parse_advisory(data, project=project, summary_max_words=summary_max_words)

    text = text.replace("\r\n", "\n")
    prose, blocks = split_blocks(text)
    for block in blocks:
        classify_block(block)
    if title is None:
        title = _title(prose)
    report = ParsedReport(
        title=title, text=text, source=source, source_id=source_id, source_url=source_url,
        reporter=reporter,
    )  # fmt: skip

    cwe = CWE_RE.search(text)
    report.cwe_stated = cwe is not None
    stated = f"CWE-{int(cwe.group(1))}" if cwe else None
    cls = classify(title, prose, stated)
    report.vuln_class = cls.title if cls else None
    report.cwe = stated or (cls.cwe if cls else None)

    # Advice on how to fix the bug names functions the code does not use yet, so it makes no claims.
    described = _without_advice(prose)
    _extract_references(
        report, described, [b for b in blocks if not _ADVICE.search(b.heading)], project
    )
    _extract_pocs(report, blocks)

    sections = _sections(prose)
    impact = next((v for k, v in sections.items() if "impact" in k and v.strip()), None)
    if impact is None and (hit := re.search(r"(?im)^\**impact\**\s*:\s*(.+)$", prose)):
        impact = hit.group(1)
    if impact:
        report.impact = truncate_words(impact.strip().split("\n\n")[0], 60)
    report.environment = [
        ln.strip(" -*\t")
        for ln in prose.splitlines()
        if re.match(
            r"^[\s*-]*(os|platform|compiler|environment|architecture|tested on)\b.*:", ln, re.I
        )
    ][:6]
    report.has_summary_paragraph = _summary_paragraph(prose, summary_max_words)
    report.component = report.files[0] if report.files else None
    report.claims = build_claims(report, described)
    report.summary = heuristic_summary(report)
    return report


def _title(prose: str) -> str:
    for line in prose.splitlines():
        match = HEADING.match(line)
        candidate = (match.group(2) or match.group(3)) if match else line.strip()
        if candidate:
            candidate = re.sub(r"^\W*(title|subject)\W*:\W*", "", candidate, flags=re.I)
            return candidate.strip("*# ")[:200] or "Untitled report"
    return "Untitled report"


def _extract_references(
    report: ParsedReport, prose: str, blocks: list[Block], project: str | None
) -> None:
    files: list[str] = []
    lines: list[LineRef] = []
    for match in BLOB_URL.finditer(report.text):
        ref, path, start, end = match.groups()
        files.append(path)
        if re.fullmatch(r"[0-9a-f]{7,40}", ref):
            report.commits.append(ref)
        if start:
            lines.append(LineRef(file=path, line=int(start), line_end=int(end) if end else None))
    report.commits += COMMIT_URL.findall(report.text)
    clean = _strip_urls(prose)
    report.commits += [c for c in COMMIT_RE.findall(clean) if re.search(r"\d", c)]
    for order, pattern in enumerate(LINE_PATTERNS):
        for match in pattern.finditer(clean):
            path, first, last = match.groups() if order < 2 else (match[3], match[1], match[2])
            lines.append(LineRef(file=path, line=int(first), line_end=int(last) if last else None))
    files += FILE_RE.findall(clean)

    functions: list[str] = []
    functions += CODE_CALL.findall(clean) + BARE_CALL.findall(clean)
    for match in NAMED.finditer(clean):
        name = match.group(1) or match.group(2)
        quoted = clean[match.end() - 1 : match.end()] in ("`", "'", '"')
        if quoted or match.group(2) or _CODE_NAME.search(name):
            functions.append(name)
    options: list[str] = []
    for inline in INLINE.findall(clean):
        token = inline.strip()
        if (
            re.fullmatch(r"[A-Za-z_]\w*(?:(?:::|->)\w+)*", token)
            and ("_" in token.strip("_") or re.search(r"[a-z][A-Z]\w", token) or "::" in token)
            and not CONSTANT.fullmatch(token)
        ):
            functions.append(token)
        if not _TOOLCHAIN.match(token):
            options += FLAG.findall(token)
    options += [o for o in FLAG.findall(re.sub(r"`[^`\n]*`", " ", clean))]
    options += [c for c in CONSTANT.findall(clean) if not _ENV_CONSTANTS.match(c)]

    for block in blocks:
        if block.kind == "trace":
            for name, path, number in FRAME_RE.findall(block.content):
                if re.search(r"sanitizer|compiler-rt|/usr/|sysdeps|libc|csu/", path):
                    continue
                report.trace.append(TraceFrame(function=name, file=path, line=int(number)))
                if _POC_FILE.search(path) or name == "main":
                    continue
                functions.append(name)
                files.append(path.lstrip("/"))
                lines.append(LineRef(file=path.lstrip("/"), line=int(number)))
        elif block.kind == "quoted":
            head = "\n".join(block.content.splitlines()[:2])
            marked = re.match(rf"\s*(?://|/\*|#)\s*(?:file:?\s*)?({_PATH})(?::(\d+))?", head, re.I)
            if marked:
                files.append(marked.group(1))
                if marked.group(2):
                    lines.append(LineRef(file=marked.group(1), line=int(marked.group(2))))
            body = "\n".join(
                ln for ln in block.content.splitlines()
                if ln.strip() and not re.fullmatch(r"\s*(//.*|/\*.*\*/|#(?!\s*\w+ ).*|\.\.\.|…)\s*", ln)
            )  # fmt: skip
            if len(re.sub(r"\W", "", body)) >= 20:
                report.snippets.append(body)
        elif block.poc_kind is PocKind.SHELL:
            for line in block.content.splitlines():
                command = line.strip().removeprefix("$ ")
                if (
                    command
                    and not _TOOLCHAIN.match(command)
                    and (project is None or re.match(rf"(\S*/)?{re.escape(project)}\b", command))
                ):
                    options += FLAG.findall(_strip_urls(command))
        elif block.poc_kind in (PocKind.C, PocKind.CPP):
            language = "cpp" if block.poc_kind is PocKind.CPP else "c"
            functions += sorted(
                f for f in called_functions(language, block.content.encode())
                if f not in LIBRARY_FUNCTIONS and "_" in f
            )  # fmt: skip
            options += [
                c for c in CONSTANT.findall(block.content)
                if re.match(r"[A-Z]+(OPT|INFO|E|M)?_", c) and project
                and c.startswith(project.upper()) and f"define {c}" not in block.content
            ]  # fmt: skip

    named_paths = {ref.file for ref in lines}
    report.files = [
        f for f in _unique([r.file for r in lines] + files)
        if not _POC_FILE.search(f) and (f in named_paths or "/" in f or f.split(".")[0])
    ]  # fmt: skip
    seen: set[tuple[str, int]] = set()
    for ref_ in lines:
        if (ref_.file, ref_.line) not in seen and not _POC_FILE.search(ref_.file):
            seen.add((ref_.file, ref_.line))
            report.lines.append(ref_)
    report.functions = [
        f for f in _unique(functions)
        if f.lower() not in _NOT_SYMBOLS and not _STANDARD_TYPES.fullmatch(f) and len(f) > 2 and f != "main"
        and not re.search(rf"(?:^|\.)(?:{SOURCE_EXT})$", f)
    ]  # fmt: skip
    report.options = _unique(options)
    report.commits = _unique(report.commits)
    report.versions = _versions(prose, project)


def _extract_pocs(report: ParsedReport, blocks: list[Block]) -> None:
    used: set[str] = set()
    shell_text = "\n".join(b.content for b in blocks if b.poc_kind is PocKind.SHELL)
    for block in blocks:
        if block.kind not in ("poc", "fragment") or block.poc_kind is None:
            continue
        name = _POC_NAMES[block.poc_kind]
        if block.poc_kind is not PocKind.SHELL:
            suffix = name[name.rindex(".") :]
            mentioned = re.findall(rf"(?<![\w/])([\w-]+{re.escape(suffix)})\b", shell_text)
            name = next((m for m in mentioned if m not in used), name)
        base, dot, ext = name.partition(".")
        number = 2
        while name in used:
            name = f"{base}{number}{dot}{ext}"
            number += 1
        used.add(name)
        report.pocs.append(
            Poc(kind=block.poc_kind, content=block.content, filename=name,
                complete=block.kind == "poc")
        )  # fmt: skip


def _nearest_file(prose: str, name: str, files: list[str]) -> str | None:
    """The file a sentence ties a function to: `foo()` in `src/foo.c`."""
    pattern = re.compile(
        rf"{re.escape(name)}(?:\([^)\n]*\))?[`'\"*]*[\s,(]+(?:function\s+)?(?:located\s+|defined\s+|"
        rf"found\s+|declared\s+)?(?:in|from|at|of|inside|within)\s+(?:the\s+)?(?:file\s+)?"
        rf"[`'\"*(]*({_PATH})"
    )
    match = pattern.search(prose)
    if match is None:
        match = re.search(rf"({_PATH})[`'\"*]*\s*[:,(]+\s*(?:function\s+)?[`'\"*]*{re.escape(name)}\b",
                          prose)  # fmt: skip
    return match.group(1) if match and match.group(1) in files else None


def build_claims(report: ParsedReport, prose: str) -> list[Claim]:
    claims: list[Claim] = []
    clean = _strip_urls(prose)

    def add(kind: ClaimKind, text: str, value: str, **more: Any) -> None:
        claims.append(Claim(id=f"C{len(claims) + 1}", kind=kind, text=text, value=value, **more))

    for version in report.versions[:6]:
        add(ClaimKind.VERSION, f"Version {version} exists", version)
    for commit in report.commits[:4]:
        add(ClaimKind.COMMIT, f"Commit {commit[:12]} exists", commit)
    traced_files = {t.file.lstrip("/") for t in report.trace}
    traced_names = {t.function for t in report.trace}
    for path in report.files[:15]:
        add(ClaimKind.FILE, f"File {path} exists", path, from_trace=path in traced_files)
    for name in report.functions[:25]:
        short = _join_names(name)
        where = _nearest_file(clean, name, report.files)
        if short in LIBRARY_FUNCTIONS:
            if where is None and len(report.files) == 1:
                where = report.files[0]
            place = f"in {where}" if where else "somewhere in the project"
            add(ClaimKind.SYMBOL, f"{name}() is used {place}", short, file=where)
        else:
            place = f" in {where}" if where else ""
            add(ClaimKind.SYMBOL, f"{name} exists{place}", short, file=where,
                from_trace=name in traced_names)  # fmt: skip
    code_names = [f for f in report.functions if _join_names(f) not in LIBRARY_FUNCTIONS]
    for ref in report.lines[:12]:
        span = f"{ref.line}" + (f"-{ref.line_end}" if ref.line_end else "")
        near = _function_for_line(clean, ref, code_names)
        text = f"{ref.file} line {span}" + (f" is in {near}" if near else " exists")
        traced = next((t for t in report.trace if t.file.lstrip("/") == ref.file
                       and t.line == ref.line), None)  # fmt: skip
        if traced and not near:
            near = _join_names(traced.function)
            text = f"{ref.file} line {span} is in {near}"
        add(ClaimKind.LINE, text, span, file=ref.file, line=ref.line, line_end=ref.line_end,
            function=near, from_trace=traced is not None)  # fmt: skip
    for snippet in report.snippets[:6]:
        first = next(ln.strip() for ln in snippet.splitlines() if ln.strip())
        where = report.files[0] if len(report.files) == 1 else None
        add(
            ClaimKind.SNIPPET,
            f"The code quoted as “{first[:60]}” is in the project",
            snippet,
            file=where,
        )
    for option in report.options[:15]:
        what = "Option" if option.startswith("--") else "Constant"
        add(ClaimKind.OPTION, f"{what} {option} exists", option)
    for sentence in _behavior_sentences(clean)[:8]:
        add(ClaimKind.BEHAVIOR, sentence, sentence)
    return claims


def _function_for_line(prose: str, ref: LineRef, names: list[str]) -> str | None:
    if not names:
        return None
    base = ref.file.split("/")[-1]
    for row in prose.splitlines():
        if base in row and re.search(rf"\b{ref.line}\b", row):
            here = [n for n in names if re.search(rf"\b{re.escape(n)}\b", row)]
            if len(here) == 1:
                return _join_names(here[0])
    return None


def _behavior_sentences(prose: str) -> list[str]:
    body = "\n".join(
        ln
        for ln in prose.splitlines()
        if not (
            HEADING.match(ln) or UNDERLINE.match(ln) or re.match(r"(?i)\W*(title|subject)\W*:", ln)
        )
    )
    found: list[str] = []
    for paragraph in re.split(r"\n\s*\n|\n(?=\s*(?:[-*+]|\d+[.)])\s)", body):
        flat = re.sub(r"\s+", " ", re.sub(r"^\s*([-*+]|\d+[.)])\s+", "", paragraph)).strip()
        for sentence in re.split(r"(?<=[.!?])\s+(?=[A-Z`])", flat):
            if len(words(sentence)) >= 5 and _BEHAVIOR.search(sentence):
                found.append(truncate_words(sentence, 40))
    return _unique(found)


def heuristic_summary(report: ParsedReport) -> str:
    """A neutral summary assembled only from extracted facts."""
    what = report.vuln_class or "an issue whose class is not stated"
    article = "" if report.vuln_class is None else ("an " if re.match(r"[aeio]|un", what) else "a ")
    text = f"The report claims {article}{what}"
    if report.cwe and report.cwe_stated:
        text += f" ({report.cwe})"
    code = [f for f in report.functions if _join_names(f) not in LIBRARY_FUNCTIONS]
    if code:
        text += f" in `{code[0]}`"
    if report.files:
        text += f" (`{report.files[0]}`)"
    text += "."
    if report.versions:
        text += f" Version{'s' if len(report.versions) > 1 else ''} named: "
        text += ", ".join(report.versions[:4]) + "."
    if report.pocs:
        kinds = ", ".join(dict.fromkeys(p.kind.value for p in report.pocs))
        text += f" It includes a proof of concept ({kinds})."
    else:
        text += " It includes no proof of concept."
    if report.impact:
        text += f" Stated impact: {report.impact}"
    return truncate_words(text, 118)


def parse_advisory(
    data: dict[str, Any], *, project: str | None = None, summary_max_words: int = 120
) -> ParsedReport:
    """Parse the repository security advisory object of the GitHub REST API."""
    author = data.get("author") or {}
    report = parse_report(
        str(data.get("description") or data.get("summary") or "") or "(empty)",
        title=str(data.get("summary") or "Untitled advisory"),
        project=project,
        summary_max_words=summary_max_words,
        source="github_advisory",
        source_id=data.get("ghsa_id"),
        source_url=data.get("html_url"),
        reporter=author.get("login") if isinstance(author, dict) else None,
    )
    cwes = data.get("cwe_ids") or []
    if cwes and not report.cwe_stated:
        report.cwe, report.cwe_stated = str(cwes[0]), True
    for item in data.get("vulnerabilities") or []:
        for version in VERSION_RE.findall(str(item.get("vulnerable_version_range") or "")):
            if version not in report.versions:
                report.versions.append(version)
                report.claims.insert(
                    0,
                    Claim(kind=ClaimKind.VERSION, text=f"Version {version} exists", value=version),
                )
    for number, claim in enumerate(report.claims, 1):
        claim.id = f"C{number}"
    return report
