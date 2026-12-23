"""Reports whose names are all real but whose bug isn't there. The cases follow patterns seen in
public reports that curl's maintainers rejected; the code is our own."""

from __future__ import annotations

from pathlib import Path

import pytest

from slopshield.card import render_card
from slopshield.config import Config
from slopshield.gitrepo import GitRepo
from slopshield.intake import _versions, parse_report
from slopshield.models import CodeFact, FactKind, QueueState, TriageResult
from slopshield.pipeline import triage

from .conftest import commit, git

CODE = """\
#include <string.h>
#include <stdlib.h>

int guarded_copy(const char *input)
{
  char room[40];
  size_t length = strlen(input);
  if(length >= sizeof(room)) {
    return -1;
  }
  strcpy(room, input);
  return room[0];
}

int bare_copy(const char *input)
{
  char room[40];
  if(!input)
    return -1;
  strcpy(room, input);
  return room[0];
}

int late_check(const char *input)
{
  char room[40];
  strcpy(room, input);
  if(strlen(input) >= sizeof(room))
    return -1;
  return room[0];
}

int skipped_check(const char *input, int strict)
{
  char room[40];
  if(strict) {
    if(strlen(input) >= sizeof(room))
      return -1;
  }
  strcpy(room, input);
  return room[0];
}

int minimum_check(const char *input)
{
  char room[40];
  size_t length = strlen(input);
  if(length < 4)
    return -1;
  if(length > 8) {
    strcpy(room, input);
    return room[0];
  }
  return 0;
}

int inside_check(const char *input)
{
  char room[40];
  if(strlen(input) < sizeof(room)) {
    strcpy(room, input);
    return room[0];
  }
  return -1;
}

int two_copies(const char *input, const char *other)
{
  char room[40];
  char more[40];
  if(strlen(input) >= sizeof(room))
    return -1;
  strcpy(room, input);
  strcpy(more, other);
  return room[0] + more[0];
}

void show_none(char *out)
{
  strcpy(out, "--:--:--");
}

int noted_copy(const char *input)
{
  char room[40];
  /* the parser never returns more than fits here */
  strcpy(room, input);
  return room[0];
}

char *exact_copy(const char *input)
{
  size_t length = strlen(input);
  char *made = malloc(length + 1);
  if(!made)
    return NULL;
  memcpy(made, input, length + 1);
  return made;
}

int log_line(void *out, const char *format, ...)
{
  return out && format;
}
"""


@pytest.fixture
def repo(tmp_path: Path) -> GitRepo:
    root = tmp_path / "tool"
    (root / "src").mkdir(parents=True)
    (root / "tests").mkdir()
    (root / "src" / "copy.c").write_text(CODE)
    (root / "tests" / "server.c").write_text("int fake_server(void)\n{\n  return 0;\n}\n")
    git(root, "init", "-q", "-b", "main")
    commit(root, "First")
    git(root, "tag", "v1.0.0")
    return GitRepo.open(str(root))


def run(repo: GitRepo, text: str) -> TriageResult:
    config = Config()
    config.stages.reproduce = False
    config.dedup.embeddings = "hashing"
    return triage(repo, parse_report(text, project="tool"), config, save=False)


def facts(result: TriageResult) -> list[CodeFact]:
    assert result.verification
    return result.verification.facts


def overflow(function: str, sink: str = "strcpy") -> str:
    return (
        f"# Buffer overflow in {function}()\n\n`{function}()` in `src/copy.c` uses `{sink}()` "
        "without checking the length of the input.\n\nAffected version: tool 1.0.0\n"
    )


def test_size_check_before_the_copy_contradicts_the_report(repo: GitRepo) -> None:
    result = run(repo, overflow("guarded_copy"))
    (fact,) = facts(result)
    assert fact.kind is FactKind.SIZE_CHECK
    assert fact.contradicts
    assert fact.location == "src/copy.c:8"
    assert "length >= sizeof(room)" in fact.text
    assert result.verdict
    assert result.verdict.state is QueueState.NEEDS_INFO
    assert result.verdict.priority < 40
    card = render_card(result)
    assert "What the code shows" in card
    assert "Which input still gets past it" in card
    assert "not proof that the report is wrong" in card


@pytest.mark.parametrize(
    "name", ["bare_copy", "late_check", "skipped_check", "minimum_check", "two_copies"]
)
def test_a_check_that_does_not_protect_the_copy_is_not_reported(repo: GitRepo, name: str) -> None:
    """The dangerous mistake: calling a real bug safe."""
    result = run(repo, overflow(name))
    assert facts(result) == []
    assert result.verdict
    assert result.verdict.priority > 60


def test_copy_inside_the_check(repo: GitRepo) -> None:
    (fact,) = facts(run(repo, overflow("inside_check")))
    assert fact.kind is FactKind.SIZE_CHECK


def test_copy_of_fixed_text(repo: GitRepo) -> None:
    (fact,) = facts(run(repo, overflow("show_none")))
    assert fact.kind is FactKind.FIXED_COPY
    assert "9 bytes" in fact.text


def test_comment_above_the_copy(repo: GitRepo) -> None:
    (fact,) = facts(run(repo, overflow("noted_copy")))
    assert fact.kind is FactKind.SIZE_COMMENT
    assert "never returns more than fits here" in fact.text


def test_buffer_allocated_for_the_size(repo: GitRepo) -> None:
    (fact,) = facts(run(repo, overflow("exact_copy", "memcpy")))
    assert fact.kind is FactKind.SIZE_CHECK
    assert "malloc(length + 1)" in fact.text


def test_line_that_moved_is_found_by_the_quoted_copy(repo: GitRepo) -> None:
    text = (
        "# Overflow\n\nsrc/copy.c line 80 runs strcpy(out, value) with no size check.\n\n"
        "Affected version: tool 1.0.0\n"
    )
    (fact,) = facts(run(repo, text))
    assert fact.kind is FactKind.FIXED_COPY


def poc(body: str) -> str:
    return overflow("bare_copy") + f"\n## Proof of concept\n\n```c\n{body}\n```\n"


def test_poc_with_its_own_copy_of_the_function(repo: GitRepo) -> None:
    body = (
        "#include <stdio.h>\nint bare_copy(const char *input)\n{\n  return input[0];\n}\n"
        'int main(void)\n{\n  printf("%d", bare_copy("x"));\n  return 0;\n}'
    )
    (fact,) = facts(run(repo, poc(body)))
    assert fact.kind is FactKind.POC_COPY


def test_poc_that_never_uses_the_project(repo: GitRepo) -> None:
    body = '#include <stdio.h>\nint main(void)\n{\n  puts("done");\n  return 0;\n}'
    (fact,) = facts(run(repo, poc(body)))
    assert fact.kind is FactKind.POC_UNRELATED


def test_poc_that_calls_the_project_raises_nothing(repo: GitRepo) -> None:
    body = 'int bare_copy(const char *);\nint main(void)\n{\n  return bare_copy("x");\n}'
    assert facts(run(repo, poc(body))) == []


def test_format_string_supplied_by_the_test_program(repo: GitRepo) -> None:
    text = (
        "# Format string vulnerability in log_line()\n\n`log_line()` in `src/copy.c` has a format "
        "string vulnerability.\n\nAffected version: tool 1.0.0\n\n## Proof of concept\n\n```c\n"
        'int log_line(void *, const char *, ...);\nint main(void)\n{\n  return log_line(0, "%d");\n}'
        "\n```\n"
    )
    (fact,) = facts(run(repo, text))
    assert fact.kind is FactKind.CALLER_FORMAT


def trace(*frames: str) -> str:
    rows = "\n".join(f"    #{n} 0x55c3d8dad4 in {f}" for n, f in enumerate(frames))
    return overflow("bare_copy") + f"\n```\n==1==ERROR: AddressSanitizer: x\n{rows}\n```\n"


def test_crash_log_from_the_reporters_own_program(repo: GitRepo) -> None:
    (fact,) = facts(run(repo, trace("hunt hunter.c:12", "main hunter.c:40")))
    assert fact.kind is FactKind.FOREIGN_TRACE


def test_reporters_file_in_a_real_trace_is_not_held_against_them(repo: GitRepo) -> None:
    result = run(repo, trace("bare_copy src/copy.c:20", "drive driver.c:9"))
    assert facts(result) == []
    assert result.verification
    assert result.verification.verified_ratio == 1.0


def test_only_test_code_is_named(repo: GitRepo) -> None:
    text = "# Overflow in the test server\n\ntests/server.c overflows.\n\nAffected version: 1.0.0\n"
    (fact,) = facts(run(repo, text))
    assert fact.kind is FactKind.TEST_CODE


# -- names that genuine advisories were wrongly doubted for ------------------------------------


@pytest.mark.parametrize(
    "sentence",
    [
        "When this happens the function would read past the end.",
        "It stores the length in a `size_t`, and the method did not reset it.",
        "Host `hostA` redirects to `hostB`.",
    ],
)
def test_plain_words_are_not_code_names(sentence: str) -> None:
    assert parse_report(f"# Bug\n\n{sentence}\n").functions == []


def test_library_function_used_through_a_wrapper(repo: GitRepo) -> None:
    (Path(repo.git_dir).parent / "src" / "wrap.c").write_text(
        "void x_free(void *);\nvoid done(void *p)\n{\n  x_free(p);\n}\n"
    )
    commit(Path(repo.git_dir).parent, "Wrap")
    git(Path(repo.git_dir).parent, "tag", "v1.1.0")
    result = run(repo, "# Double free\n\nThe pointer is passed to `free()` twice.\n")
    assert result.verification
    assert result.verification.verified_ratio is None or result.verification.verified_ratio == 1.0


@pytest.mark.parametrize(
    ("text", "project", "found"),
    [
        ("- **Affected versions:** cfgline 4.7.1", "cfgline-test", ["4.7.1"]),
        ("The parser crashes in cfgline 1.2.0 on a long name.", "cfgline-test", ["1.2.0"]),
        ("Affected versions\n\n1.2.3", None, ["1.2.3"]),
        (
            "## Affected version\ncurl 8.7.1 LibreSSL/3.3.6 Platform: macOS 25.0.0",
            "curl",
            ["8.7.1"],
        ),
        ("This needs TLS\n1.3 to work", "curl", []),
        ("Version: Python 3.12", "curl", []),
    ],
)
def test_versions(text: str, project: str | None, found: list[str]) -> None:
    assert _versions(text, project) == found
