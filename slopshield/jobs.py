"""What to do for a report, issue or pull request on GitHub. Shared by the App and the Action."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from .card import render_card
from .config import Config, load_config
from .github import GitHub
from .gitrepo import GitRepo
from .intake import parse_advisory, parse_report
from .models import ParsedReport, TriageResult
from .osv import query_package
from .pipeline import Source, triage
from .pr import PullRequest, mentioned_issues, render_pr_card, triage_pr
from .store import Store

log = logging.getLogger("slopshield.jobs")


@dataclass
class Outcome:
    result: TriageResult
    card: str
    config: Config


def sources_for(api: GitHub, config: Config) -> dict[str, Source]:
    sources: dict[str, Source] = {
        "Repository advisories": api.known_advisories,
        "Repository issues": api.known_issues,
    }
    package = config.project.package
    if config.dedup.osv and package:
        sources["OSV.dev"] = lambda: query_package(package.ecosystem, package.name)
    return sources


def _run(
    api: GitHub, repo: GitRepo, config: Config, report: ParsedReport, store: Store | None
) -> Outcome:
    result = triage(
        repo, report, config, repo_name=api.repo, store=store, sources=sources_for(api, config),
        save=store is not None,
    )  # fmt: skip
    return Outcome(result, render_card(result), config)


def advisory_job(api: GitHub, repo: GitRepo, ghsa_id: str, store: Store | None) -> Outcome:
    config = load_config(repo)
    report = parse_advisory(
        api.advisory(ghsa_id),
        project=config.project.name or repo.name,
        summary_max_words=config.policies.summary_max_words,
    )
    outcome = _run(api, repo, config, report, store)
    if config.posting.advisory_comment:
        api.post_advisory_comment(ghsa_id, outcome.card)
    return outcome


def issue_job(api: GitHub, repo: GitRepo, number: int, store: Store | None) -> Outcome:
    config = load_config(repo)
    issue = api.issue(number)
    report = parse_report(
        issue.get("body") or "(empty)",
        title=issue.get("title") or f"Issue {number}",
        project=config.project.name or repo.name,
        summary_max_words=config.policies.summary_max_words,
        source="github_issue",
        source_id=f"#{number}",
        source_url=issue.get("html_url"),
        reporter=(issue.get("user") or {}).get("login"),
    )
    outcome = _run(api, repo, config, report, store)
    if config.posting.issue_comment:
        api.post_issue_comment(number, outcome.card)
    return outcome


def pull_job(api: GitHub, repo: GitRepo, number: int, store: Store | None) -> Outcome:
    config = load_config(repo)
    data: dict[str, Any] = api.pull(number)
    title, body = data.get("title") or "", data.get("body") or ""
    if repo.resolve(data["head"]["sha"]) is None:
        repo.git("fetch", "--quiet", "origin", f"+refs/pull/{number}/head:refs/pull/{number}/head")
    pr = PullRequest(
        number=number,
        title=title,
        body=body,
        author=(data.get("user") or {}).get("login"),
        base=data["base"]["sha"],
        head=data["head"]["sha"],
        url=data.get("html_url"),
        issues={n: api.issue_info(n) for n in mentioned_issues(title, body)},
    )
    result = triage_pr(repo, pr, config)
    result.repo = api.repo
    card = render_pr_card(result)
    if store is not None:
        store.save(result, card)
    if config.posting.pr_comment:
        api.post_issue_comment(number, card)
    return Outcome(result, card, config)


def run_job(kind: str, target: str, api: GitHub, repo: GitRepo, store: Store | None) -> Outcome:
    if kind == "advisory":
        return advisory_job(api, repo, target, store)
    if kind == "issue":
        return issue_job(api, repo, int(target), store)
    if kind == "pull_request":
        return pull_job(api, repo, int(target), store)
    raise ValueError(f"unknown job kind {kind!r}")
