from __future__ import annotations

import json

import pytest

from slopshield.intake import parse_report, words
from slopshield.models import ClaimKind, PocKind

from .conftest import report


def test_extracts_the_facts_of_a_good_report() -> None:
    parsed = parse_report(report("heap_overflow.md"), project="cfgline")
    assert parsed.title == "Heap buffer overflow in cfg_parse_line() with long names"
    assert parsed.vuln_class == "heap buffer overflow"
    assert parsed.cwe == "CWE-122" and parsed.cwe_stated
    assert parsed.files == ["src/cfgline.c"]
    assert parsed.functions[0] == "cfg_parse_line"
    assert parsed.versions == ["1.2.0"], "gcc 14.2 is not a project version"
    assert [p.kind for p in parsed.pocs] == [PocKind.C]
    assert parsed.pocs[0].complete
    assert len(parsed.snippets) == 1, "the PoC is not a quote from the project"
    assert parsed.has_summary_paragraph
    assert parsed.impact and "corrupt the heap" in parsed.impact
    assert parsed.environment == ["Environment: Debian 13, gcc 14.2"]


def test_summary_is_short_and_makes_no_judgement() -> None:
    for name in ("heap_overflow.md", "hallucinated.md", "recursion.md"):
        parsed = parse_report(report(name))
        assert len(words(parsed.summary)) <= 120
        assert "The report claims" in parsed.summary


def test_missing_summary_paragraph_is_reported() -> None:
    assert not parse_report(report("hallucinated.md")).has_summary_paragraph


def test_functions_named_only_in_the_fix_are_not_claims() -> None:
    parsed = parse_report(report("hallucinated.md"), project="cfgline")
    assert "strcpy" in parsed.functions
    assert "strncpy" not in parsed.functions


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("see lib/ws.c:581 for details", ("lib/ws.c", 581, None)),
        ("see `lib/ws.c` line 581 for details", ("lib/ws.c", 581, None)),
        ("on line 581 of lib/ws.c it breaks", ("lib/ws.c", 581, None)),
        ("lib/ws.c, lines 10-20", ("lib/ws.c", 10, 20)),
        ("https://github.com/curl/curl/blob/master/lib/ws.c#L10-L20", ("lib/ws.c", 10, 20)),
    ],
)
def test_line_references(text: str, expected: tuple[str, int, int | None]) -> None:
    ref = parse_report(f"# Bug\n\n{text}").lines[0]
    assert (ref.file, ref.line, ref.line_end) == expected


def test_stack_trace_frames_become_claims_but_libraries_do_not() -> None:
    text = """# Crash

```
==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x60
    #0 0x4a in __asan_memcpy /build/llvm/compiler-rt/lib/asan/asan_interceptors.cpp:22:3
    #1 0x5b in cfg_parse_line /home/me/cfgline/src/cfgline.c:41:3
    #2 0x6c in main /home/me/poc.c:9:3
```
"""
    parsed = parse_report(text)
    assert parsed.functions == ["cfg_parse_line"]
    assert [(r.file, r.line) for r in parsed.lines] == [("home/me/cfgline/src/cfgline.c", 41)]
    assert not parsed.pocs


def test_versions_of_other_software_are_ignored() -> None:
    text = "# x\n\nTested with curl 8.5.0 on Ubuntu 22.04 with OpenSSL 3.0.2, HTTP/1.1, CVSS 9.8."
    assert parse_report(text, project="curl").versions == ["8.5.0"]


def test_console_block_is_a_shell_poc_and_flags_are_options() -> None:
    text = "# x\n\n## Steps\n\n```console\n$ gcc -o a a.c --param x\n$ curl --no-such-flag http://x\n```\n"
    parsed = parse_report(text, project="curl")
    assert parsed.pocs[0].kind is PocKind.SHELL
    assert parsed.options == ["--no-such-flag"]


def test_c_without_main_under_a_poc_heading_is_a_fragment() -> None:
    parsed = parse_report("# x\n\n## PoC\n\n```c\ncfg_parse_line(big);\n```\n")
    assert len(parsed.pocs) == 1 and not parsed.pocs[0].complete


def test_advisory_json() -> None:
    data = {
        "ghsa_id": "GHSA-aaaa-bbbb-cccc",
        "summary": "Heap overflow in foo_parse",
        "description": "`foo_parse()` in src/foo.c overflows.",
        "author": {"login": "someone"},
        "cwe_ids": ["CWE-122"],
        "vulnerabilities": [{"vulnerable_version_range": "<= 1.2.3"}],
        "html_url": "https://github.com/a/b/security/advisories/GHSA-aaaa-bbbb-cccc",
    }
    parsed = parse_report(json.dumps(data))
    assert parsed.source == "github_advisory"
    assert parsed.source_id == "GHSA-aaaa-bbbb-cccc"
    assert parsed.reporter == "someone"
    assert parsed.cwe == "CWE-122"
    assert parsed.versions == ["1.2.3"]
    assert [c.id for c in parsed.claims] == [f"C{i + 1}" for i in range(len(parsed.claims))]
    assert any(c.kind is ClaimKind.VERSION for c in parsed.claims)


@pytest.mark.parametrize(
    "text", ["", "x", "```", "# \n", "{not json", "\x00\x01", "`" * 5000, "#" * 5000]
)
def test_odd_input_does_not_crash(text: str) -> None:
    parse_report(text)


def test_large_input_is_fast() -> None:
    import time

    started = time.monotonic()
    parse_report(("a_b " * 20 + "src/x.c " + "(" * 20 + "\n") * 3000)
    assert time.monotonic() - started < 10
