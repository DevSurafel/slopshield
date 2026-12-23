"""Running the stages in order. The CLI, the GitHub App and the Action all call ``triage``."""

from __future__ import annotations

import logging
import time
import uuid
from collections.abc import Callable, Iterable

import httpx
from cvss.exceptions import CVSSError

from . import __version__
from .bisect import bisect
from .card import render_card
from .config import Config
from .dedup import KnownIssue, add_runtime_matches, crash_key, find_duplicates
from .drafts import make_drafts
from .embeddings import get_embedder
from .gitrepo import GitError, GitRepo
from .intake import build_claims, split_blocks, truncate_words
from .llm import (
    UNTRUSTED,
    LlmError,
    Provider,
    SeverityAnswer,
    _wrap,
    adapt_poc,
    extract,
    make_provider,
)
from .models import (
    ParsedReport,
    PocKind,
    ReproOutcome,
    ReproResult,
    SeverityDraft,
    TriageResult,
)
from .reproduce import reproduce, save_logs
from .severity import draft_severity, score_vector
from .store import Store
from .verdict import decide
from .verify import verify
from .vouch import vouch_status
from .vulnclass import CLASSES

log = logging.getLogger("slopshield")
Source = Callable[[], Iterable[KnownIssue]]


def triage(
    repo: GitRepo,
    report: ParsedReport,
    config: Config,
    *,
    repo_name: str | None = None,
    ref: str | None = None,
    store: Store | None = None,
    sources: dict[str, Source] | None = None,
    provider: Provider | None = None,
    save: bool = True,
) -> TriageResult:
    """Run every enabled stage. A stage that fails leaves a note; it never hides the others."""
    started = time.monotonic()
    result = TriageResult(
        repo=repo_name or repo.name, report=report, slopshield_version=__version__
    )
    if provider is None:
        try:
            provider = make_provider(config.llm)
        except LlmError as exc:
            result.notes.append(f"LLM is off: {exc}")
    if provider is not None:
        result.llm = provider.use
        _llm_extract(provider, result)

    result.verification = verify(repo, report, ref)

    known: list[KnownIssue] = []
    if config.stages.dedup:
        known = _dedup(result, config, store, sources or {})

    if config.stages.reproduce:
        _reproduce(result, repo, config, provider)
        if result.dedup and result.repro and result.repro.outcome is ReproOutcome.REPRODUCED:
            add_runtime_matches(
                result.dedup,
                known,
                crash_key(result.repro.finding),
                result.bisect.commit if result.bisect else None,
                config.dedup.threshold,
            )

    if config.stages.severity:
        result.severity = draft_severity(report, result.repro)
        if provider is not None:
            _llm_severity(provider, result)

    history = store.reporter_history(result.repo, report.reporter) if store else {}
    result.verdict = decide(result, config, history, vouch_status(repo, report.reporter))
    if config.stages.drafts:
        result.drafts = make_drafts(result, repo, provider)
    result.seconds = round(time.monotonic() - started, 2)
    if store is not None and save:
        store.save(result, "")
        if result.repro and result.repro.script:
            save_logs(result.repro, result.id)
        store.save(result, render_card(result))
    else:
        result.id = uuid.uuid4().hex[:12]
        if result.repro and result.repro.script and save:
            save_logs(result.repro, result.id)
    return result


def _why(exc: Exception) -> str:
    if isinstance(exc, httpx.HTTPStatusError):
        code = exc.response.status_code
        if code in (403, 404):
            return (
                f" (GitHub answered {code}: give the app read access to 'Repository security "
                "advisories', or the repository does not have them)"
            )
        return f" (the server answered {code})"
    return f" ({type(exc).__name__})"


def _dedup(
    result: TriageResult, config: Config, store: Store | None, sources: dict[str, Source]
) -> list[KnownIssue]:
    report = result.report
    known: list[KnownIssue] = []
    notes: list[str] = []
    if store is not None:
        exclude = (report.source, report.source_id) if report.source_id else None
        known += store.known_issues(result.repo, exclude=exclude)
    for name, fetch in sources.items():
        try:
            known += [k for k in fetch() if k.id != report.source_id]
        except Exception as exc:
            log.warning("could not read %s", name, exc_info=True)
            notes.append(
                f"{name} could not be read{_why(exc)}, so this report was not compared with them."
            )
    embedder = get_embedder(config.dedup.embeddings, config.dedup.model)
    result.dedup = find_duplicates(report, known, embedder, threshold=config.dedup.threshold)
    result.dedup.notes += notes
    return known


def _reproduce(
    result: TriageResult, repo: GitRepo, config: Config, provider: Provider | None
) -> None:
    report = result.report
    verification = result.verification
    assert verification is not None  # noqa: S101 - set by the caller
    pocs = [p for p in report.pocs if p.complete]
    adapted = False
    if report.pocs and not any(p.kind is not PocKind.SHELL for p in pocs) and provider is not None:
        fragments = [p for p in report.pocs if not p.complete]
        if fragments:
            try:
                poc = adapt_poc(provider, report, _build_context(repo, verification.ref))
            except LlmError as exc:
                result.notes.append(f"The PoC fragment could not be adapted: {exc}")
            else:
                if poc is not None:
                    pocs, adapted = [poc], True
    try:
        repro, job, engine = reproduce(
            repo, verification.ref, report, config, pocs or list(report.pocs)
        )
    except GitError as exc:
        result.repro = ReproResult(outcome=ReproOutcome.SKIPPED, reason=str(exc))
        return
    repro.adapted_by_llm = adapted
    result.repro = repro
    if (
        config.stages.bisect
        and repro.outcome is ReproOutcome.REPRODUCED
        and repro.finding
        and job
        and engine
    ):
        result.bisect = bisect(
            repo,
            verification.ref,
            job,
            repro.finding.kind,
            engine,
            max_seconds=config.bisect.max_seconds,
        )


def _build_context(repo: GitRepo, ref: str) -> str:
    headers = [f for f in repo.files(ref) if f.endswith((".h", ".hpp"))][:40]
    return "Headers: " + (", ".join(headers) or "none")


def _llm_extract(provider: Provider, result: TriageResult) -> None:
    report = result.report
    try:
        found, dropped = extract(provider, report)
    except LlmError as exc:
        result.notes.append(f"LLM extraction failed, so rules were used: {exc}")
        return
    report.extraction = f"rules + {provider.use.model}"
    report.summary = truncate_words(found.summary, 118) or report.summary
    for name in ("files", "functions", "versions", "options"):
        current: list[str] = getattr(report, name)
        current += [v for v in getattr(found, name) if v not in current]
    if report.vuln_class is None and found.vulnerability_class:
        report.vuln_class = found.vulnerability_class
        report.cwe = report.cwe or next(c.cwe for c in CLASSES if c.title == report.vuln_class)
    report.impact = report.impact or found.impact
    report.claims = build_claims(report, split_blocks(report.text)[0])
    if dropped:
        result.notes.append(
            f"{len(dropped)} names from the LLM were dropped because the report does not contain them."
        )


def _llm_severity(provider: Provider, result: TriageResult) -> None:
    observed = ""
    if result.repro and result.repro.finding:
        observed = (
            f"\n\nObserved in a sandbox: {result.repro.outcome} {result.repro.finding.detail}"
        )
    try:
        answer = provider.ask(
            "severity",
            "You draft CVSS v4.0 base vectors for maintainers. Score only what the evidence supports. "
            f"{UNTRUSTED}",
            f"{_wrap(result.report)}{observed}",
            SeverityAnswer,
        )
        score, rating = score_vector(answer.vector)
    except (LlmError, ValueError, CVSSError) as exc:
        result.notes.append(f"LLM severity was not usable, so rules were used: {exc}")
        return
    rationale: dict[str, str] = {}
    for entry in answer.rationale[:11]:
        metric, _, text = entry.partition(":")
        rationale[metric.strip()[:4]] = text.strip()[:300]
    cwe = answer.cwe if answer.cwe and answer.cwe.startswith("CWE-") else None
    result.severity = SeverityDraft(
        vector=answer.vector,
        score=score,
        rating=rating,
        cwe=result.report.cwe or cwe,
        rationale=rationale,
        source=provider.use.model,
    )
