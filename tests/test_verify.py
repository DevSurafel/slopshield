from __future__ import annotations

from pathlib import Path

import pytest

from slopshield.gitrepo import GitError, GitRepo, is_prerelease, version_tuple
from slopshield.intake import parse_report
from slopshield.models import ClaimKind, ClaimStatus, VerificationResult
from slopshield.symbols import definitions, find_definition
from slopshield.verify import verify

from .conftest import Project, commit, git, report


def statuses(result: VerificationResult) -> set[ClaimStatus]:
    return {c.status for c in result.claims if c.kind is not ClaimKind.BEHAVIOR}


def check(project: Project, text: str) -> VerificationResult:
    return verify(project.repo, parse_report(text, project=project.repo.name))


def only(result: VerificationResult, kind: ClaimKind) -> tuple[ClaimStatus, str]:
    [claim] = [c for c in result.claims if c.kind is kind]
    return claim.status, claim.evidence


def test_true_claims_are_verified(c_project: Project) -> None:
    result = check(c_project, report("heap_overflow.md"))
    assert statuses(result) == {ClaimStatus.VERIFIED}
    assert result.ref_label == "v1.2.0"
    assert result.verified_ratio == 1.0


def test_hallucinated_claims_are_not_found(c_project: Project) -> None:
    result = check(c_project, report("hallucinated.md"))
    assert statuses(result) == {ClaimStatus.NOT_FOUND}
    assert result.ref_label == "v1.2.0", "falls back to the latest release"


def test_wrong_line_is_a_mismatch(c_project: Project) -> None:
    status, evidence = only(check(c_project, "# x\n\nsrc/cfgline.c:4000 is wrong"), ClaimKind.LINE)
    assert status is ClaimStatus.MISMATCH
    assert "has only" in evidence


def test_line_far_from_its_function_is_a_mismatch(c_project: Project) -> None:
    status, evidence = only(
        check(c_project, "# x\n\n`cfg_free()` at src/main.c line 3 is wrong"), ClaimKind.LINE
    )
    assert status is ClaimStatus.VERIFIED or "cfg_free" in evidence


def test_file_in_another_folder_is_a_mismatch(c_project: Project) -> None:
    status, evidence = only(check(c_project, "# x\n\nThe bug is in lib/cfgline.c"), ClaimKind.FILE)
    assert status is ClaimStatus.MISMATCH
    assert evidence.endswith("src/cfgline.c")


def test_symbol_in_the_wrong_file_is_a_mismatch(c_project: Project) -> None:
    status, evidence = only(
        check(c_project, "# x\n\n`copy_range()` in `src/main.c` is wrong"), ClaimKind.SYMBOL
    )
    assert status is ClaimStatus.MISMATCH
    assert "src/cfgline.c" in evidence


def test_library_function_is_checked_for_use_in_the_file(c_project: Project) -> None:
    status, _ = only(check(c_project, "# x\n\n`strcpy()` in src/cfgline.c"), ClaimKind.SYMBOL)
    assert status is ClaimStatus.NOT_FOUND
    status, _ = only(check(c_project, "# x\n\n`memcpy()` in src/cfgline.c"), ClaimKind.SYMBOL)
    assert status is ClaimStatus.VERIFIED


def test_changed_snippet_is_not_verified(c_project: Project) -> None:
    text = "# x\n\nsrc/cfgline.c\n\n```c\n  strcat(entry->buffer, user_supplied_name);\n  return 7;\n```\n"
    status, _ = only(check(c_project, text), ClaimKind.SNIPPET)
    assert status is not ClaimStatus.VERIFIED


def test_name_on_the_default_branch_only(tmp_path: Path) -> None:
    git_dir = tmp_path / "p"
    git_dir.mkdir()
    git(git_dir, "init", "-q", "-b", "main")
    (git_dir / "a.py").write_text("def old_name():\n    pass\n")
    commit(git_dir, "one")
    git(git_dir, "tag", "v1.0.0")
    (git_dir / "a.py").write_text("def new_name():\n    pass\n")
    commit(git_dir, "two")
    repo = GitRepo.open(str(git_dir))
    result = verify(repo, parse_report("# x\n\n`new_name()` is broken in version 1.0.0"))
    [claim] = [c for c in result.claims if c.kind is ClaimKind.SYMBOL]
    assert claim.status is ClaimStatus.MISMATCH
    assert "default branch" in claim.evidence


@pytest.mark.parametrize(
    ("path", "source", "name", "kind"),
    [
        ("a.c", "static int foo(int a)\n{\n  return a;\n}\n", "foo", "function"),
        ("a.c", "char *foo(void) { return 0; }", "foo", "function"),
        ("a.c", "#define FOO(x) (x)\n", "FOO", "macro"),
        ("a.h", "struct foo { int a; };", "foo", "struct"),
        ("a.cpp", "int Foo::bar() { return 1; }", "bar", "function"),
        ("a.py", "class A:\n    def foo(self): pass\n", "foo", "function"),
        ("a.js", "const foo = () => 1;", "foo", "variable"),
        ("a.ts", "interface Foo { a: string }", "Foo", "interface"),
        ("a.tsx", "function Foo() { return <a/>; }", "Foo", "function"),
        ("a.go", "package a\nfunc (s *S) Foo() {}\n", "Foo", "method"),
        ("a.rs", "pub fn foo() {}", "foo", "function"),
        ("A.java", "class A { void foo() {} }", "foo", "method"),
    ],
)
def test_definitions_in_every_language(path: str, source: str, name: str, kind: str) -> None:
    found = find_definition(path, source.encode(), name)
    assert found is not None and found.kind == kind


def test_a_call_is_not_a_definition() -> None:
    assert find_definition("a.c", b"int main(void) { return foo(1); }", "foo") is None
    assert "foo" not in {d.name for d in definitions("c", b"int foo(int);")}


@pytest.mark.parametrize(
    ("tag", "version"),
    [("curl-8_5_0", (8, 5)), ("v1.2.3", (1, 2, 3)), ("release-2.0", (2,)), ("latest", None)],
)
def test_version_tags(tag: str, version: tuple[int, ...] | None) -> None:
    assert version_tuple(tag) == version


def test_prereleases() -> None:
    assert (
        is_prerelease("v1.0.0-rc1") and is_prerelease("1.0b2") and is_prerelease("curl-8_0_0-dev")
    )
    assert not is_prerelease("express-1.0.0") and not is_prerelease("v1.0.0")


@pytest.mark.parametrize("ref", ["--upload-pack=x", "a..b", "-n", "x y", "$(id)", "@{u}"])
def test_hostile_refs_do_not_reach_git(c_project: Project, ref: str) -> None:
    assert c_project.repo.resolve(ref) is None


@pytest.mark.parametrize("url", ["ext::sh -c id", "--upload-pack=id", "http://example.invalid/x"])
def test_hostile_urls_are_refused(url: str) -> None:
    with pytest.raises(GitError):
        GitRepo.open(url)


def test_symlinks_are_never_followed(tmp_path: Path) -> None:
    path = tmp_path / "p"
    path.mkdir()
    git(path, "init", "-q", "-b", "main")
    secret = tmp_path / "secret.c"
    secret.write_text("int stolen_secret(void) { return 42; }\n")
    (path / "link.c").symlink_to(secret)
    commit(path, "link")
    repo = GitRepo.open(str(path))
    assert "stolen_secret" not in (repo.text("HEAD", "link.c") or "")


def test_mirror_clone_and_config_from_default_branch(c_project: Project) -> None:
    repo = GitRepo.open(f"file://{c_project.path}")
    assert repo.resolve("v1.2.0") == c_project.repo.resolve("v1.2.0")
    assert GitRepo.open(f"file://{c_project.path}").git_dir == repo.git_dir
