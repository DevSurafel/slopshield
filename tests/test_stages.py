"""Duplicates, severity, verdict, card, config, vouch and the store."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from slopshield.card import code, esc, fence, render_card
from slopshield.config import Config, ConfigError, load_config, parse_config
from slopshield.dedup import KnownIssue, add_runtime_matches, find_duplicates
from slopshield.embeddings import HashingEmbedder
from slopshield.intake import parse_report
from slopshield.models import (
    Finding,
    QueueState,
    ReproOutcome,
    ReproResult,
    TriageResult,
)
from slopshield.osv import to_issue
from slopshield.pipeline import triage
from slopshield.severity import draft_severity, score_vector
from slopshield.store import Store
from slopshield.vouch import parse_vouched

from .conftest import Project, commit, git, new_repo, report


def known(name: str) -> KnownIssue:
    parsed = parse_report(report(name))
    return KnownIssue(source="local", id=name, title=parsed.title, text=parsed.text)


def run(project: Project, name: str, config: Config, store: Store | None = None) -> TriageResult:
    parsed = parse_report(
        report(name), project=project.repo.name, source_id=name, reporter="reporter"
    )
    return triage(project.repo, parsed, config, store=store, save=store is not None)


# -- duplicates ----------------------------------------------------------------------------------


def test_the_right_duplicate_ranks_first_with_reasons() -> None:
    query = parse_report(report("heap_overflow_duplicate.md"))
    corpus = [known("recursion.md"), known("heap_overflow.md"), known("self_inflicted.md")]
    result = find_duplicates(query, corpus, HashingEmbedder())
    assert result.candidates[0].id == "heap_overflow.md"
    assert any("same function" in r for r in result.candidates[0].reasons)


def test_identical_text_is_a_duplicate() -> None:
    query = parse_report(report("recursion.md"))
    result = find_duplicates(query, [known("recursion.md")], HashingEmbedder())
    assert result.candidates[0].score >= 0.9
    assert result.cluster_id == "local:recursion.md"


def test_unrelated_reports_are_not_duplicates() -> None:
    query = parse_report(report("recursion.md"))
    result = find_duplicates(query, [known("heap_overflow.md")], HashingEmbedder())
    assert all(c.score < 0.72 for c in result.candidates)
    assert result.cluster_id is None


def test_same_crash_is_a_duplicate_without_shared_wording() -> None:
    query = parse_report("# Something odd\n\nIt breaks.")
    issue = KnownIssue(source="local", id="a", title="Other", text="Words", crash="x in f")
    result = find_duplicates(query, [issue], HashingEmbedder())
    add_runtime_matches(result, [issue], "x in f", None, 0.72)
    assert result.candidates[0].score == 0.9
    assert result.cluster_id == "local:a"


def test_osv_record() -> None:
    issue = to_issue(
        {
            "id": "GHSA-1",
            "summary": "S",
            "details": "D",
            "database_specific": {"cwe_ids": ["CWE-1"]},
        }
    )
    assert (issue.id, issue.title, issue.cwe) == ("GHSA-1", "S", "CWE-1")
    assert to_issue({"id": "X"}).title == "X"


# -- severity ------------------------------------------------------------------------------------


def test_severity_draft_is_a_valid_v4_vector() -> None:
    draft = draft_severity(parse_report(report("heap_overflow.md")))
    assert draft is not None
    assert score_vector(draft.vector) == (draft.score, draft.rating)
    assert set(draft.rationale) == {
        "AV",
        "AC",
        "AT",
        "PR",
        "UI",
        "VC",
        "VI",
        "VA",
        "SC",
        "SI",
        "SA",
    }


def test_known_score() -> None:
    # Example from the CVSS v4.0 specification's highest base score.
    vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
    assert score_vector(vector) == (10.0, "Critical")


@pytest.mark.parametrize("vector", ["", "CVSS:3.1/AV:N", "CVSS:4.0/AV:X", "nonsense"])
def test_bad_vectors_are_refused(vector: str) -> None:
    with pytest.raises(ValueError):
        score_vector(vector)


def test_no_severity_without_a_known_class() -> None:
    assert draft_severity(parse_report("# Please look\n\nSomething is odd.")) is None


# -- verdict -------------------------------------------------------------------------------------


def test_states(c_project: Project, config: Config) -> None:
    good = run(c_project, "heap_overflow.md", config).verdict
    bad = run(c_project, "hallucinated.md", config).verdict
    assert good and bad
    assert good.state is QueueState.READY
    assert bad.state is QueueState.INVALID_CLAIMS
    assert good.priority > bad.priority + 40


def test_missing_information(c_project: Project, config: Config) -> None:
    parsed = parse_report(
        "# Memory leak\n\nThere is a leak somewhere in the parser I think, maybe."
    )
    config.policies.require_summary_paragraph = True
    verdict = triage(c_project.repo, parsed, config, save=False).verdict
    assert verdict and verdict.state is QueueState.NEEDS_INFO
    assert len(verdict.missing) == 3


def test_every_signal_is_in_the_card(c_project: Project, config: Config) -> None:
    result = run(c_project, "heap_overflow.md", config)
    card = render_card(result)
    assert result.verdict
    for signal in result.verdict.signals:
        assert signal.name in card
    assert "draft for the maintainer" in card


def test_reporter_history_counts(c_project: Project, config: Config, tmp_path: Path) -> None:
    store = Store.at(tmp_path / "s.db")
    first = run(c_project, "heap_overflow.md", config, store)
    assert store.resolve(first.id, "rejected")
    assert store.reporter_history(c_project.repo.name, "reporter") == {"rejected": 1}
    verdict = run(c_project, "recursion.md", config, store).verdict
    assert verdict
    [signal] = [s for s in verdict.signals if s.name == "reporter history"]
    assert signal.value == 0.0 and "0 accepted, 1 rejected" in signal.explanation


# -- card ----------------------------------------------------------------------------------------


def test_untrusted_text_is_neutralised() -> None:
    hostile = "<img src=x> @maintainer ![a](http://e.vil/p.png) | `x` </details>\n## Fake"
    out = esc(hostile)
    assert "<" not in out and "\n" not in out
    assert "@maintainer" not in out
    assert "http://" not in out
    assert "\\|" in out and "\\!" in out
    assert code("a`b|c") == "`` a`b¦c ``"
    assert fence("```\nx").startswith("````")


def test_card_never_labels_people(c_project: Project, config: Config) -> None:
    for name in ("heap_overflow.md", "hallucinated.md", "self_inflicted.md"):
        card = render_card(run(c_project, name, config)).lower()
        footer = card.rindex("slopshield 0")
        for word in ("slop", "spam", "ai-generated", "fake", "cheat", "bot"):
            assert word not in card[:footer]


def test_reproduced_card(c_project: Project, config: Config) -> None:
    result = run(c_project, "heap_overflow.md", config)
    result.repro = ReproResult(
        outcome=ReproOutcome.REPRODUCED,
        reason="observed",
        script="echo hi",
        run_log="ERROR: AddressSanitizer: x\nShadow bytes around the buggy address:\n 00",
        finding=Finding(kind="x", detail="x", location="a.c:1", in_project=True),
    )
    card = render_card(result)
    assert "Exact script that ran" in card and "echo hi" in card
    assert "Shadow bytes" not in card


# -- config, vouch, store ------------------------------------------------------------------------


def test_config_rejects_unknown_keys_and_bad_values() -> None:
    with pytest.raises(ConfigError, match=r"stages\.reprodce"):
        parse_config("stages: {reprodce: true}")
    with pytest.raises(ConfigError):
        parse_config("version: 2")
    with pytest.raises(ConfigError):
        parse_config("a: [")
    assert parse_config("").posting.issue_comment is False


def test_defaults_are_private() -> None:
    config = Config()
    assert config.llm.provider == "none" and not config.llm.allow_cloud
    assert not any(config.posting.model_dump().values())
    assert not config.stages.drafts and not config.dedup.osv and not config.sandbox.allow_rootful


def test_config_comes_from_the_default_branch(tmp_path: Path) -> None:
    from slopshield.gitrepo import GitRepo

    from .conftest import FIXTURES

    path = new_repo(FIXTURES / "tinytmpl", tmp_path / "p")
    (path / "slopshield.yml").write_text("dedup: {threshold: 0.5}\n")
    commit(path, "config")
    git(path, "checkout", "-q", "-b", "contributor")
    (path / "slopshield.yml").write_text("llm: {provider: openai, model: x, allow_cloud: true}\n")
    commit(path, "change the config")
    repo = GitRepo.open(str(path))
    repo.default_branch = "main"
    assert load_config(repo).dedup.threshold == 0.5
    assert load_config(repo).llm.provider == "none"


def test_vouch_file() -> None:
    text = "# list\nAlice\ngithub:bob\n-github:carol reason here\n-dave\ngitlab:erin\n"
    assert parse_vouched(text) == {
        "alice": True, "bob": True, "carol": False, "dave": False, "gitlab:erin": True,
    }  # fmt: skip


def test_store_replaces_the_same_report_and_clusters(
    c_project: Project, config: Config, tmp_path: Path
) -> None:
    url = os.environ.get("SLOPSHIELD_TEST_DATABASE_URL") or f"sqlite:///{tmp_path / 's.db'}"
    store = Store(url)
    first = run(c_project, "heap_overflow.md", config, store)
    again = run(c_project, "heap_overflow.md", config, store)
    assert first.id == again.id
    assert not (again.dedup and again.dedup.candidates), "a report is not its own duplicate"
    copy = parse_report(report("heap_overflow.md"), source_id="copy", project="cfgline")
    second = triage(c_project.repo, copy, config, store=store)
    row = store.get(second.id)
    assert (row and row.cluster_id == f"local:{first.id}") or (row and row.cluster_id == first.id)
    assert store.resolve(first.id, "accepted") and not store.resolve("missing", "accepted")
    with pytest.raises(ValueError):
        store.resolve(first.id, "spam")


def test_jobs_run_once(tmp_path: Path) -> None:
    store = Store.at(tmp_path / "s.db")
    assert store.enqueue("d1", {"a": 1})
    assert not store.enqueue("d1", {"a": 1})
    job = store.next_job()
    assert job and job.payload == {"a": 1}
    assert store.next_job() is None
    store.finish_job(job.id)
    assert store.next_job() is None
