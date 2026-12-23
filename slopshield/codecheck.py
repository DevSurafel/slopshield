"""Stage 2b: facts in the code that speak against a report whose names are all real.

A report can name a real file, function and line and still describe a bug that isn't there. This
module reads the code around the named place and collects what a maintainer would point out first:
a size check before the copy, a copy of fixed text, a proof of concept that never uses the project.

These are facts with a location, not verdicts. A size check can itself be wrong, which is how many
real bugs look. So a fact turns into a question for the reporter, it never rejects a report, and a
reproduced crash overrules all of them.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from tree_sitter import Node

from .gitrepo import GitRepo
from .intake import LIBRARY_FUNCTIONS
from .models import (
    ClaimKind,
    ClaimStatus,
    CodeFact,
    FactKind,
    ParsedReport,
    PocKind,
    VerificationResult,
)
from .symbols import (
    FUNCTION_KINDS,
    Definition,
    called_functions,
    definitions,
    language_of,
    parse_tree,
)
from .verify import Verifier, is_test

# Copy functions: position of the size argument, or None when they copy until a terminator.
_COPIES: dict[str, int | None] = {
    "strcpy": None, "stpcpy": None, "strcat": None, "sprintf": None, "vsprintf": None,
    "memcpy": 2, "memmove": 2, "strncpy": 2, "strncat": 2, "strlcpy": 2, "strlcat": 2,
    "snprintf": 1, "vsnprintf": 1,
}  # fmt: skip
_SINK = re.compile(rf"\b({'|'.join(_COPIES)})\b")
_SAYS_UNCHECKED = re.compile(
    r"(?i)\b(?:without|no|lacks?|lack of|missing|absence of|never|not|doesn't|fails? to|"
    r"insufficient|improper|inadequate)\b[^.\n]{0,40}?"
    r"\b(?:bounds?|boundary|length|size)\b[- ]?(?:\w+[- ]){0,2}?(?:check|valid|verif)"
    r"|\b(?:not|doesn't|never|without)\b[^.\n]{0,20}?\b(?:check|valid|verif)\w*[^.\n]{0,25}?"
    r"\b(?:bounds?|length|size)\b"
)
_SIZE_WORDS = re.compile(
    r"(?i)\b(length|size|fits?|bound\w*|room|large enough|big enough|overflow\w*|long enough)\b"
)
_QUOTED_CALL = re.compile(rf"\b({'|'.join(_COPIES)})\s*\(\s*([A-Za-z_]\w*)")
_NEAR_LINE = 6
_MAX_CALLS = 12


@dataclass(frozen=True)
class _Place:
    path: str
    source: bytes
    language: str
    function: Definition
    line: int | None = None


def _text(node: Node | None) -> str:
    return "" if node is None else (node.text or b"").decode("utf-8", "replace")


def _flat(node: Node | None, limit: int = 90) -> str:
    text = re.sub(r"\s+", " ", re.sub(r"/\*.*?\*/", "", _text(node), flags=re.S)).strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _walk(node: Node) -> Iterator[Node]:
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


def _names(node: Node | None) -> set[str]:
    if node is None:
        return set()
    kinds = ("identifier", "field_identifier")
    return {_text(n) for n in _walk(node) if n.type in kinds} - {"sizeof", "strlen", "NULL"}


def _line(node: Node) -> int:
    return int(node.start_point[0]) + 1


def _callee(node: Node) -> str:
    return _text(node.child_by_field_name("function"))


def _arguments(call: Node) -> list[Node]:
    listed = call.child_by_field_name("arguments")
    return [c for c in listed.named_children if c.type != "comment"] if listed else []


def _function_node(place: _Place) -> Node | None:
    for node in _walk(parse_tree(place.language, place.source)):
        if node.type == "function_definition" and _line(node) == place.function.start:
            return node
    return None


# -- which code the report is about ------------------------------------------------------------


def _places(verifier: Verifier, report: ParsedReport) -> list[_Place]:
    """Functions the report points at: by line first, else by name."""
    found: dict[tuple[str, int], _Place] = {}

    def add(path: str, wanted: Definition | None, line: int | None) -> None:
        language = language_of(path)
        source = verifier.repo.show(verifier.ref, path)
        if wanted and source and language in ("c", "cpp"):
            found.setdefault((path, wanted.start), _Place(path, source, language, wanted, line))

    for ref in report.lines[:8]:
        path, exact = verifier.locate(ref.file, verifier.ref)
        language = language_of(path) if path else None
        source = verifier.repo.show(verifier.ref, path) if path and exact else None
        if path and source and language in ("c", "cpp"):
            around = [
                d for d in definitions(language, source)
                if d.kind == "function" and d.start <= ref.line <= d.end
            ]  # fmt: skip
            add(path, around[-1] if around else None, ref.line)
    preferred = verifier.locate(report.files[0], verifier.ref)[0] if report.files else None
    for name in report.functions[:12]:
        if name in _COPIES:
            continue
        hit = verifier.define(re.split(r"::|->|\.", name)[-1], verifier.ref, preferred)
        if hit and hit[1].kind == "function":
            add(hit[0], hit[1], None)
    return list(found.values())[:8]


def _places_by_copy(verifier: Verifier, report: ParsedReport, prose: str) -> list[_Place]:
    """Functions of the named files that hold the copy the report quotes, as in
    ``memcpy(dbuf, ...)``. Used when it names no function, or a line that has moved."""
    quoted = set(_QUOTED_CALL.findall(prose))
    sinks = set(_SINK.findall(prose))
    out: list[_Place] = []
    for name in report.files[:3]:
        path, exact = verifier.locate(name, verifier.ref)
        language = language_of(path) if path and exact else None
        source = verifier.repo.show(verifier.ref, path) if path and language else None
        if path is None or source is None or language not in ("c", "cpp"):
            continue
        calls = [
            n for n in _walk(parse_tree(language, source))
            if n.type == "call_expression" and _callee(n) in sinks
        ]  # fmt: skip
        if quoted:
            calls = [
                c for c in calls if (_callee(c), _text(next(iter(_arguments(c)), None))) in quoted
            ]
        elif len(calls) > 2:
            continue  # the report could be about any of them
        for call in calls[:3]:
            line = _line(call)
            holders = [
                d for d in definitions(language, source)
                if d.kind == "function" and d.start <= line <= d.end
            ]  # fmt: skip
            if holders:
                out.append(_Place(path, source, language, holders[-1], line))
    return out


# -- size checks and fixed copies --------------------------------------------------------------


def _leaves(node: Node | None) -> bool:
    kinds = ("return_statement", "goto_statement", "break_statement", "continue_statement")
    return node is not None and any(n.type in kinds for n in _walk(node))


def _assigns(node: Node | None, names: set[str]) -> bool:
    return node is not None and any(
        n.type == "assignment_expression" and _names(n.child_by_field_name("left")) & names
        for n in _walk(node)
    )


def _limits(condition: Node, names: set[str], target: str, *, stops: bool) -> bool:
    """Does the condition set an upper limit on a size of this copy?

    ``stops`` is True for an early exit, as in ``if(length >= limit) return``, and False when the
    copy is inside, as in ``if(length < limit) copy``. A check for a minimum length has the
    opposite direction and protects nothing, and comparing with 0 or 1 is a check for "empty".
    """
    for node in _walk(condition):
        if node.type != "binary_expression":
            continue
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        operator = _text(node.child_by_field_name("operator"))
        if operator not in ("<", ">", "<=", ">="):
            continue
        larger, smaller = (left, right) if operator in (">", ">=") else (right, left)
        size, limit = (larger, smaller) if stops else (smaller, larger)
        if any(re.fullmatch(r"\(?[01]\)?[uUlL]*", _text(s)) for s in (size, limit)):
            continue
        if "sizeof" in _text(size) and "sizeof" not in _text(limit):
            continue  # the buffer is on the side of the size: the wrong way round
        if _names(size) & (names - {target}) or f"sizeof({target})" in re.sub(
            r"\s|(?<=sizeof)(?=\w)", "", _text(limit)
        ):
            return True
    return False


def _sizes_of(names: set[str], body: Node, before: int) -> set[str]:
    """Variables that hold a length of one of ``names``, as in ``len = strlen(src)``."""
    out: set[str] = set()
    for node in _walk(body):
        if _line(node) > before or node.type not in ("assignment_expression", "init_declarator"):
            continue
        value = node.child_by_field_name("right") or node.child_by_field_name("value")
        target = node.child_by_field_name("left") or node.child_by_field_name("declarator")
        if value is not None and "strlen" in _text(value) and _names(value) & names:
            out |= _names(target)
    return out


def _guard(call: Node, body: Node, names: set[str], target: str) -> Node | None:
    """The closest earlier ``if`` that compares a size of this copy and changes what happens."""
    ancestors = set()
    node: Node | None = call
    while node is not None and node.id != body.id:
        ancestors.add(node.id)
        node = node.parent
    ancestors.add(body.id)
    best: Node | None = None
    for item in _walk(body):
        if item.type != "if_statement" or item.start_byte >= call.start_byte:
            continue
        condition = item.child_by_field_name("condition")
        then = item.child_by_field_name("consequence")
        if condition is None:
            continue
        inside = then is not None and then.id in ancestors
        # An earlier check counts only when the copy cannot be reached around it.
        passed = item.parent is not None and item.parent.id in ancestors and not inside
        protects = (inside and _limits(condition, names, target, stops=False)) or (
            passed
            and (_leaves(then) or _assigns(then, names))
            and _limits(condition, names, target, stops=True)
        )
        if protects and (best is None or item.start_byte > best.start_byte):
            best = item
    return best


def _array_size(name: str, body: Node) -> str | None:
    for node in _walk(body):
        if (
            node.type == "array_declarator"
            and _text(node.child_by_field_name("declarator")) == name
        ):
            return _text(node.child_by_field_name("size")) or None
    return None


def _allocated(target: str, body: Node, names: set[str], before: int) -> Node | None:
    """``target = malloc(n + 1)`` where n is a size of this copy."""
    for node in _walk(body):
        if _line(node) > before or node.type not in ("assignment_expression", "init_declarator"):
            continue
        left = node.child_by_field_name("left") or node.child_by_field_name("declarator")
        value = node.child_by_field_name("right") or node.child_by_field_name("value")
        if value is None or target not in _names(left):
            continue
        calls = [n for n in _walk(value) if n.type == "call_expression"]
        if any(re.search(r"(?i)alloc", _callee(c)) and _names(c.child_by_field_name("arguments"))
               & names for c in calls):  # fmt: skip
            return node
    return None


def _comment_above(call: Node) -> Node | None:
    """A comment about sizes directly above the statement that holds the call."""
    node: Node | None = call
    while node is not None and node.type not in ("expression_statement", "declaration"):
        node = node.parent
    above = node.prev_named_sibling if node else None
    if node is None or above is None or above.type != "comment":
        return None
    touches = int(node.start_point[0]) - int(above.end_point[0]) <= 1
    return above if touches and _SIZE_WORDS.search(_text(above)) else None


def _why_safe(call: Node, body: Node) -> tuple[FactKind, str, int] | None:
    """(kind, what the code does, line) if something limits this copy, else None."""
    name = _callee(call)
    args = _arguments(call)
    if len(args) < 2:
        return None
    target, source = args[0], args[1]
    target_name = _text(target)
    size_at = _COPIES[name]
    size = args[size_at] if size_at is not None and len(args) > size_at else None

    if name in ("strcpy", "stpcpy", "strcat") and source.type == "string_literal":
        length = len(re.sub(r"\\(x[0-9a-fA-F]+|[0-7]{1,3}|.)", "x", _text(source))) - 2 + 1
        room = _array_size(target_name, body)
        into = f" into {target_name}[{room}]" if room else ""
        return (
            FactKind.FIXED_COPY,
            f"copies the fixed text {_flat(source, 40)} ({length} bytes){into}, not input",
            _line(call),
        )
    if size is not None and re.fullmatch(rf"\(?sizeof\s*\(?\s*\*?\s*{re.escape(target_name.lstrip('&'))}\s*\)?"
                        r"(\s*-\s*1)?\)?", _text(size)):  # fmt: skip
        return FactKind.FIXED_COPY, f"limits the copy to {_flat(size)}", _line(call)

    names = _names(size) if size is not None else _names(source)
    names |= _sizes_of(_names(source), body, _line(call))
    if target.type == "identifier":
        names.add(target_name)
    names -= {n for n in names if n.isupper()}
    guard = _guard(call, body, names, target_name)
    if guard is not None:
        condition = _flat(guard.child_by_field_name("condition"))
        return FactKind.SIZE_CHECK, f"checks the size first: if{condition}", _line(guard)
    if target.type == "identifier":
        made = _allocated(target_name, body, names - {target_name}, _line(call))
        if made is not None:
            return FactKind.SIZE_CHECK, f"allocates the buffer for this size: {_flat(made)}", _line(
                made)  # fmt: skip
    note = _comment_above(call)
    if note is not None:
        said = re.sub(r"\s+", " ", re.sub(r"^/[*/]+|\*+/$|\n\s*(\*|//)", " ", _text(note))).strip()
        said = said if len(said) <= 160 else said[:159] + "…"
        return FactKind.SIZE_COMMENT, f"has a comment above this copy: “{said}”", _line(note)
    return None


def _copy_facts(verifier: Verifier, report: ParsedReport, prose: str) -> list[CodeFact]:
    sinks = set(_SINK.findall(prose)) - {"snprintf", "vsnprintf"}
    unchecked = _SAYS_UNCHECKED.search(prose) is not None
    out: list[CodeFact] = []
    seen: set[tuple[str, int]] = set()

    def places() -> Iterator[_Place]:
        yield from _places(verifier, report)
        if not seen:
            yield from _places_by_copy(verifier, report, prose)

    for place in places():
        root = _function_node(place)
        body = root.child_by_field_name("body") if root else None
        if body is None:
            continue
        calls = [n for n in _walk(body) if n.type == "call_expression" and _callee(n) in _COPIES]
        if place.line is not None:
            near = [c for c in calls if abs(_line(c) - place.line) <= _NEAR_LINE]
            named = [c for c in near if _callee(c) in sinks]
            calls = named or near
            if calls:
                closest = min(abs(_line(c) - place.line) for c in calls)
                calls = [c for c in calls if abs(_line(c) - place.line) == closest]
        else:
            calls = [c for c in calls if _callee(c) in sinks]
        if not calls or len(calls) > _MAX_CALLS:
            continue
        reasons = [_why_safe(c, body) for c in calls]
        seen |= {(place.path, _line(c)) for c in calls}
        # With one copy left unexplained, the report may well be about that one.
        if any(r is None for r in reasons):
            continue
        for reason in reasons:
            assert reason is not None  # noqa: S101 - checked above
            kind, what, line = reason
            name = place.function.name
            contradicts = kind is FactKind.SIZE_CHECK and unchecked
            asks = {
                FactKind.SIZE_CHECK: "Which input still gets past it, and with what values?",
                FactKind.SIZE_COMMENT: "Why is that comment wrong?",
            }.get(kind, "How does that write outside the buffer?")
            question = f"{place.path}:{line} {what}. {asks}"
            out.append(
                CodeFact(
                    kind=kind,
                    text=f"{name}() {what}"
                    + (", while the report says there is no such check" if contradicts else ""),
                    location=f"{place.path}:{line}",
                    question=question,
                    contradicts=contradicts,
                )
            )
    return out[:3]


# -- proof of concept and pasted crash logs ----------------------------------------------------


def _poc_facts(verifier: Verifier, report: ParsedReport) -> list[CodeFact]:
    pocs = [p for p in report.pocs if p.complete and p.kind in (PocKind.C, PocKind.CPP)]
    if not pocs or any(p.kind is PocKind.SHELL and _runs_project(p.content, verifier.repo)
                       for p in report.pocs):  # fmt: skip
        return []

    def in_project(name: str) -> str | None:
        hit = verifier.define(name, verifier.ref)
        return hit[0] if hit and hit[1].kind in FUNCTION_KINDS else None

    copies: list[tuple[str, str]] = []
    for poc in pocs:
        language = "cpp" if poc.kind is PocKind.CPP else "c"
        source = poc.content.encode()
        headers = re.findall(r'^\s*#\s*include\s*[<"]([^>"]+)[>"]', poc.content, re.M)
        if any(verifier.locate(h, verifier.ref)[1] and "/" in h for h in headers) or any(
            h == f.rsplit("/", 1)[-1] for h in headers for f in verifier.repo.files(verifier.ref)
        ):
            uses_header = True
        else:
            uses_header = False
        called = called_functions(language, source) - LIBRARY_FUNCTIONS
        if any(in_project(n) for n in sorted(called)[:40]):
            return []
        for item in definitions(language, source):
            if item.kind == "function" and item.name != "main" and len(item.name) > 3:
                path = in_project(item.name)
                if path and not is_test(path):
                    copies.append((item.name, path))
        if uses_header and not copies:
            return []
    if copies:
        name, path = copies[0]
        return [
            CodeFact(
                kind=FactKind.POC_COPY,
                text=f"the test program contains its own copy of {name}() and never calls the "
                "project's code, so a crash in it says nothing about the project",
                location=path,
                question=f"A test program that links with the project and calls the real {name}(), "
                "not a copy of it.",
            )
        ]
    return [
        CodeFact(
            kind=FactKind.POC_UNRELATED,
            text="the test program never calls the project's code, so a crash in it says nothing "
            "about the project",
            location=pocs[0].filename,
            question="A test program or command that uses this project's own code.",
        )
    ]


def _format_fact(verifier: Verifier, report: ParsedReport) -> list[CodeFact]:
    """A test program that passes its own format string to a printf-like function shows how that
    function is meant to work. The bug would be the project passing input as the format."""
    if report.vuln_class is None or "format string" not in report.vuln_class.lower():
        return []
    for poc in report.pocs:
        if poc.kind not in (PocKind.C, PocKind.CPP):
            continue
        language = "cpp" if poc.kind is PocKind.CPP else "c"
        for name in sorted(called_functions(language, poc.content.encode()) - LIBRARY_FUNCTIONS):
            hit = verifier.define(name, verifier.ref)
            source = verifier.repo.show(verifier.ref, hit[0]) if hit else None
            if hit is None or source is None:
                continue
            lines = source.decode("utf-8", "replace").splitlines()[hit[1].start - 1 :][:4]
            head = " ".join(lines).split("{")[0]
            if re.search(r"\b(format|fmt)\b[^)]*\.\.\.", head):
                place = f"{hit[0]}:{hit[1].start}"
                return [
                    CodeFact(
                        kind=FactKind.CALLER_FORMAT,
                        text=f"{name}() takes a format string by design, like printf(), and here "
                        "the test program itself supplies it",
                        location=place,
                        question="The place where the project itself passes outside input to "
                        f"{name}() as the format string.",
                    )
                ]
    return []


def _runs_project(script: str, repo: GitRepo) -> bool:
    stem = re.split(r"[-_.]", repo.name)[0].lower()
    return any(
        re.match(rf"\s*(?:\$\s+)?(?:\S*/)?{re.escape(stem)}\b", ln.lower())
        for ln in script.splitlines()
    )


def _trace_facts(verifier: Verifier, report: ParsedReport) -> list[CodeFact]:
    if not report.trace:
        return []
    inside = [f for f in report.trace if verifier.locate(f.file, verifier.ref)[0]]
    if inside:
        return []
    first = report.trace[0]
    name = first.file.rsplit("/", 1)[-1]
    return [
        CodeFact(
            kind=FactKind.FOREIGN_TRACE,
            text=f"the pasted crash log points only to files that are not in the project ({name})",
            location=f"{name}:{first.line}",
            question="A crash log whose stack trace goes through this project's code.",
        )
    ]


def _test_code_fact(verification: VerificationResult) -> list[CodeFact]:
    """All the code that was found is test or example code."""
    # Only files the report names itself. A bare word may match something in a test by chance.
    paths = [
        c.evidence for c in verification.claims
        if c.kind is ClaimKind.FILE and c.status is ClaimStatus.VERIFIED
    ]  # fmt: skip
    if not paths or not all(is_test(p) for p in paths):
        return []
    return [
        CodeFact(
            kind=FactKind.TEST_CODE,
            text=f"all the code it names is test or example code ({paths[0]}), which is usually "
            "not part of what users install",
            location=paths[0],
            question="How this reaches people who use the project, since the code named is only "
            "test or example code.",
        )
    ]


def check_code(
    verifier: Verifier, report: ParsedReport, verification: VerificationResult, prose: str
) -> list[CodeFact]:
    return [
        *_copy_facts(verifier, report, prose),
        *_poc_facts(verifier, report),
        *_format_fact(verifier, report),
        *_trace_facts(verifier, report),
        *_test_code_fact(verification),
    ]
