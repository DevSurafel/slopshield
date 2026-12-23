"""A small table of vulnerability classes: how reports name them, their CWE, and what a
reproduction of that class looks like. CWE names follow https://cwe.mitre.org/data/index.html."""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class VulnClass:
    key: str
    cwe: str
    title: str
    pattern: str
    observed: frozenset[str] = field(default_factory=frozenset)
    """Sanitizer or crash kinds that confirm this class."""


def _kinds(*names: str) -> frozenset[str]:
    return frozenset(names)


# Order matters: the first match wins, so specific names come before general ones.
CLASSES: tuple[VulnClass, ...] = (
    VulnClass(
        "use-after-free",
        "CWE-416",
        "use after free",
        r"use[- ]after[- ]free|\buaf\b",
        _kinds("heap-use-after-free", "stack-use-after-return", "stack-use-after-scope"),
    ),
    VulnClass(
        "double-free",
        "CWE-415",
        "double free",
        r"double[- ]free",
        _kinds("attempting", "double-free"),
    ),
    VulnClass(
        "stack-overflow",
        "CWE-121",
        "stack buffer overflow",
        r"stack[- ](based )?(buffer[- ])?overflow",
        _kinds("stack-buffer-overflow", "dynamic-stack-buffer-overflow", "stack-overflow"),
    ),
    VulnClass(
        "heap-overflow",
        "CWE-122",
        "heap buffer overflow",
        r"heap[- ](based )?(buffer[- ])?overflow",
        _kinds("heap-buffer-overflow"),
    ),
    VulnClass(
        "out-of-bounds-read",
        "CWE-125",
        "out-of-bounds read",
        r"out[- ]of[- ]bounds? read|\boob read|(buffer )?over-?read",
        _kinds(
            "heap-buffer-overflow",
            "stack-buffer-overflow",
            "global-buffer-overflow",
            "container-overflow",
            "out-of-bounds",
        ),
    ),
    VulnClass(
        "out-of-bounds-write",
        "CWE-787",
        "out-of-bounds write",
        r"out[- ]of[- ]bounds? write|\boob write",
        _kinds("heap-buffer-overflow", "stack-buffer-overflow", "global-buffer-overflow"),
    ),
    VulnClass(
        "buffer-overflow",
        "CWE-120",
        "buffer overflow",
        r"buffer[- ]overflow|buffer overrun|out[- ]of[- ]bounds",
        _kinds(
            "heap-buffer-overflow",
            "stack-buffer-overflow",
            "global-buffer-overflow",
            "dynamic-stack-buffer-overflow",
            "out-of-bounds",
        ),
    ),
    VulnClass(
        "null-dereference",
        "CWE-476",
        "NULL pointer dereference",
        r"null[- ](pointer[- ])?deref\w*|null pointer",
        _kinds("SEGV", "SIGSEGV", "null-pointer"),
    ),
    VulnClass(
        "integer-overflow",
        "CWE-190",
        "integer overflow",
        r"integer (overflow|wrap\w*)|int(eger)?[- ]overflow",
        _kinds("signed-integer-overflow", "integer-overflow", "allocation-size-too-big"),
    ),
    VulnClass(
        "format-string",
        "CWE-134",
        "format string",
        r"format[- ]string",
        _kinds("SEGV", "SIGSEGV"),
    ),
    VulnClass(
        "memory-leak",
        "CWE-401",
        "memory leak",
        r"memory leak|leaks? memory",
        _kinds("leak"),
    ),
    VulnClass(
        "recursion",
        "CWE-674",
        "uncontrolled recursion",
        r"(uncontrolled|unbounded|infinite|deep\w*) recursion|recursionerror|stack exhaustion",
        _kinds("stack-overflow", "RecursionError"),
    ),
    VulnClass(
        "infinite-loop",
        "CWE-835",
        "infinite loop",
        r"(infinite|endless|never-ending) loop|busy[- ]loop",
        _kinds("timeout"),
    ),
    VulnClass(
        "redos",
        "CWE-1333",
        "regular expression denial of service",
        r"\bredos\b|regular expression denial|catastrophic backtracking|quadratic",
        _kinds("timeout"),
    ),
    VulnClass(
        "sql-injection",
        "CWE-89",
        "SQL injection",
        r"sql[- ]injection|\bsqli\b",
    ),
    VulnClass(
        "command-injection",
        "CWE-78",
        "OS command injection",
        r"(os |shell )?command[- ]injection|shell injection",
    ),
    VulnClass(
        "xss",
        "CWE-79",
        "cross-site scripting",
        r"cross[- ]site[- ]scripting|\bxss\b",
    ),
    VulnClass(
        "path-traversal",
        "CWE-22",
        "path traversal",
        r"(path|directory)[- ]traversal|zip[- ]slip",
    ),
    VulnClass("ssrf", "CWE-918", "server-side request forgery", r"\bssrf\b|server[- ]side request"),
    VulnClass("csrf", "CWE-352", "cross-site request forgery", r"\bcsrf\b|cross[- ]site request"),
    VulnClass(
        "deserialization",
        "CWE-502",
        "unsafe deserialization",
        r"(unsafe|insecure|untrusted) deseriali[sz]ation|pickle\.loads",
    ),
    VulnClass(
        "request-smuggling",
        "CWE-444",
        "HTTP request smuggling",
        r"request smuggling",
    ),
    VulnClass(
        "code-injection",
        "CWE-94",
        "code injection",
        r"code (injection|execution)|\brce\b",
    ),
    VulnClass(
        "race-condition",
        "CWE-362",
        "race condition",
        r"race condition|toctou",
    ),
    VulnClass(
        "certificate-validation",
        "CWE-295",
        "improper certificate validation",
        r"certificate (validation|verification|check|pinning)",
    ),
    VulnClass(
        "information-leak",
        "CWE-200",
        "exposure of sensitive information",
        r"(information|credential|password|cookie|token) (leak|disclosure|exposure)|leaks? (the )?"
        r"(credential|password|cookie|token)",
    ),
    VulnClass(
        "denial-of-service",
        "CWE-400",
        "uncontrolled resource consumption",
        r"denial[- ]of[- ]service|\bdos\b|resource (exhaustion|consumption)",
        _kinds("timeout", "allocation-size-too-big", "out-of-memory", "MemoryError"),
    ),
)

BY_KEY = {c.key: c for c in CLASSES}
BY_CWE = {c.cwe: c for c in CLASSES}
_COMPILED = [(re.compile(c.pattern, re.I), c) for c in CLASSES]


def classify(title: str, text: str, cwe: str | None = None) -> VulnClass | None:
    """The class a report claims. The title counts first, then a stated CWE, then the body."""
    for regex, cls in _COMPILED:
        if regex.search(title):
            return cls
    if cwe and cwe in BY_CWE:
        return BY_CWE[cwe]
    best: tuple[int, VulnClass] | None = None
    for regex, cls in _COMPILED:
        match = regex.search(text)
        if match and (best is None or match.start() < best[0]):
            best = (match.start(), cls)
    return best[1] if best else None
