"""Deciding from a program's output whether the reported bug showed itself.

The output comes from untrusted code. A PoC could print a fake sanitizer report, so a finding only
counts when its stack trace points into the project, and a PoC that contains sanitizer text itself
is refused. A determined forger can still get past this; the card shows the exact script so that a
person can see what ran.
"""

from __future__ import annotations

import re
import signal

from .models import Finding
from .vulnclass import VulnClass

SRC = "/work/src/"
POC = "/work/poc/"
_FRAME = re.compile(r"^\s*#(\d+)\s+0x[0-9a-f]+\s+(?:in\s+(\S+)(?:\([^)]*\))?\s+)?(\S+?)(?::(\d+))?(?::\d+)?\s*(?:\(.*)?$")  # fmt: skip
_UBSAN = re.compile(r"^(\S+?):(\d+):\d+: runtime error: (.+)$", re.M)
_ASAN = re.compile(r"ERROR: (Address|Leak|Memory|Thread)Sanitizer: ([\w-]+)")
_FORGED = re.compile(r"(Address|Leak|Memory|Thread|Undefined\w*)Sanitizer:|runtime error:")
_TRACE_FILE = re.compile(r'^\s*File "([^"]+)", line (\d+), in (\S+)', re.M)
_ALWAYS_BAD = {"RecursionError", "MemoryError"}
_DOS = {"infinite-loop", "redos", "denial-of-service", "recursion"}
_UBSAN_KINDS = (
    ("signed-integer-overflow", r"signed integer overflow"),
    ("null-pointer", r"null pointer"),
    ("out-of-bounds", r"out of bounds"),
    ("integer-overflow", r"unsigned integer overflow|outside the range of representable"),
)


def forged(poc_text: str) -> bool:
    return bool(_FORGED.search(poc_text))


_RUNTIME = re.compile(
    r"libsanitizer/|compiler-rt/|sysdeps/|(^|/)csu/|(^|/)nptl/|libstdc\+\+|libgcc|bits/string_fort"
)


def _where(path: str) -> str:
    if _RUNTIME.search(path):
        return "system"
    if path.startswith(SRC):
        return "project"
    if path.startswith(POC):
        return "poc"
    if path.startswith("/") or path.startswith("("):
        return "system"
    return "project"


def _frames(text: str) -> list[tuple[str, str, str]]:
    """Frames of the first stack trace: (function, path, line)."""
    frames: list[tuple[str, str, str]] = []
    for row in text.splitlines():
        match = _FRAME.match(row)
        if match:
            if match.group(1) == "0" and frames:
                break
            frames.append((match.group(2) or "", match.group(3), match.group(4) or ""))
        elif frames and not row.strip():
            break
    return frames


def _locate(text: str) -> tuple[str | None, str | None, bool]:
    """(function, location, in_project) for the innermost frame that isn't a system library."""
    for function, path, line in _frames(text):
        place = _where(path)
        if place == "system":
            continue
        clean = path.removeprefix(SRC).removeprefix(POC)
        return function or None, f"{clean}:{line}" if line else clean, place == "project"
    return None, None, False


def judge(
    output: str,
    exit_code: int | None,
    *,
    timed_out: bool,
    cls: VulnClass | None,
    report_text: str,
    expect: str | None = None,
    instrumented: bool = False,
) -> tuple[bool, Finding | None, str]:
    """(reproduced, finding, reason)."""
    if expect:
        match = re.search(expect, output, re.M)
        if match:
            shown = match.group(0)[:120]
            return True, Finding(
                kind="expected-output", detail=f"output matched the expected pattern: {shown}",
                in_project=True,
            ), "the output shows the wrong behavior the maintainer described"  # fmt: skip

    report = _ASAN.search(output)
    if report:
        kind = report.group(2)
        tail = output[report.start() :]
        if report.group(1) == "Leak" or kind == "detected":
            kind = "leak"
        if kind == "attempting":
            kind = "double-free" if "double-free" in tail[:200] else "bad-free"
        if kind == "unknown-crash" and "allocated by thread" in tail:
            kind = "heap-buffer-overflow"
        function, location, inside = _locate(tail)
        finding = Finding(
            kind=kind,
            detail=f"{kind} ({report.group(1)}Sanitizer)",
            function=function,
            location=location,
            in_project=inside,
        )
        if not inside:
            if location:
                return (
                    False,
                    finding,
                    (f"the crash is in the PoC's own code at {location}, not in the project"),
                )
            return False, finding, "the sanitizer report has no frame in the project's source"
        if kind == "leak" and (cls is None or cls.key != "memory-leak"):
            return False, finding, "only a memory leak was seen, which the report doesn't claim"
        return True, finding, _agreement(kind, cls)

    undefined = _UBSAN.search(output)
    if undefined and _where(undefined.group(1)) == "project":
        message = undefined.group(3)
        kind = next((k for k, p in _UBSAN_KINDS if re.search(p, message)), "undefined-behavior")
        finding = Finding(
            kind=kind,
            detail=f"undefined behavior: {message[:120]} (UBSan)",
            location=f"{undefined.group(1).removeprefix(SRC)}:{undefined.group(2)}",
            in_project=True,
        )
        if cls and kind in cls.observed:
            return True, finding, _agreement(kind, cls)
        if exit_code is not None and exit_code < 128 and not timed_out:
            return (
                False,
                finding,
                ("only undefined behavior of a different kind than the report claims was seen"),
            )

    if timed_out:
        finding = Finding(kind="timeout", detail="the PoC did not finish within the time limit")
        if cls and cls.key in _DOS:
            finding.in_project = True
            return True, finding, "it ran into the time limit, which fits the claimed class"
        return False, finding, "it ran into the time limit, which the report doesn't claim"

    if exit_code is not None and exit_code > 128 and exit_code - 128 in {
        signal.SIGSEGV, signal.SIGABRT, signal.SIGBUS, signal.SIGFPE, signal.SIGILL,
    }:  # fmt: skip
        name = signal.Signals(exit_code - 128).name
        if instrumented:
            # The build has AddressSanitizer, which would have reported a crash in the project.
            return (
                False,
                Finding(kind=name, detail=f"terminated by {name}"),
                (f"it ended with {name}, but no sanitizer report ties that to the project's code"),
            )
        finding = Finding(kind=name, detail=f"terminated by {name}", in_project=True)
        return (
            True,
            finding,
            ("the process crashed, but without a sanitizer report the location is not known"),
        )

    python = _python(output, report_text)
    if python:
        return python
    if exit_code:
        return False, None, f"the PoC exited with status {exit_code} and no crash was seen"
    return (
        False,
        None,
        (
            "the PoC ran to the end and no crash was seen. A bug that shows as wrong output needs "
            "--expect or poc.expect"
        ),
    )


def _agreement(kind: str, cls: VulnClass | None) -> str:
    if cls is None:
        return f"observed {kind}; the report names no class"
    if kind in cls.observed:
        return f"observed {kind}, which fits the claimed {cls.title}"
    return f"observed {kind}, but the report claims {cls.title}"


def _python(output: str, report_text: str) -> tuple[bool, Finding | None, str] | None:
    start = output.rfind("Traceback (most recent call last):")
    if start < 0:
        return None
    trace = output[start:]
    frames = _TRACE_FILE.findall(trace)
    error = re.search(r"^([A-Za-z_][\w.]*)(?::|$)", trace.split("\n", 1)[-1], re.M)
    names = re.findall(
        r"^([A-Za-z_][\w.]*(?:Error|Exception|Exit|Interrupt|Warning))\b", trace, re.M
    )
    if not frames or not (names or error):
        return None
    name = (names[-1] if names else error.group(1) if error else "").rsplit(".", 1)[-1]
    inside = [f for f in frames if f[0].startswith(SRC)]
    if not inside:
        return False, None, f"the PoC itself failed with {name}, outside the project's code"
    path, line, function = inside[-1]
    finding = Finding(
        kind=name,
        detail=f"uncaught {name}",
        function=None if function.startswith("<") else function,
        location=f"{path.removeprefix(SRC)}:{line}",
        in_project=True,
    )
    if name in _ALWAYS_BAD or re.search(rf"\b{re.escape(name)}\b", report_text):
        return True, finding, f"observed {name} raised from the project"
    return False, finding, f"the project raised {name}, which the report doesn't mention"
