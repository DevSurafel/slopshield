"""The lighter pipeline for pull requests."""

from __future__ import annotations

import re
import time

from pydantic import BaseModel, Field

from . import __version__, sandbox
from .card import code, esc, fence, trim_log
from .config import Config
from .gitrepo import GitRepo
from .intake import LIBRARY_FUNCTIONS, parse_report
from .models import (
    Claim,
    ClaimKind,
    ClaimStatus,
    QueueState,
    ReproOutcome,
    ReproResult,
    Signal,
    TriageResult,
    Verdict,
)
from .recipes import choose_recipe
from .reproduce import ReproJob, run_job
from .verify import Verifier

_ISSUE = re.compile(r"(?<![\w/&])#(\d{1,7})\b")
_FIXES = re.compile(r"(?i)\b(?:fix(?:e[sd])?|close[sd]?|resolve[sd]?)\b[:\s]+#(\d+)")
_CLAIMS_FIX = re.compile(r"(?i)\b(fix(es|ed)?|bug|vulnerab|crash|leak|overflow|regression)\b")
LARGE_LINES = 500
LARGE_FILES = 20


class IssueInfo(BaseModel):
    number: int
    title: str = ""
    state: str = ""
    exists: bool = True


class PullRequest(BaseModel):
    number: int
    title: str
    body: str = ""
    author: str | None = None
    base: str
    head: str
    url: str | None = None
    issues: dict[int, IssueInfo] = Field(default_factory=dict)
    """Issues the description mentions, looked up by the caller."""


def mentioned_issues(pr_title: str, pr_body: str) -> list[int]:
    return sorted({int(n) for n in _ISSUE.findall(f"{pr_title}\n{pr_body}")})[:20]


def triage_pr(repo: GitRepo, pr: PullRequest, config: Config) -> TriageResult:
    started = time.monotonic()
    base, head = repo.resolve(pr.base), repo.resolve(pr.head)
    if base is None or head is None:
        raise ValueError("the pull request's commits are not in the local clone")
    merge_base = repo.git("merge-base", base, head).strip()
    report = parse_report(
        f"# {pr.title}\n\n{pr.body}", project=config.project.name or repo.name, source="github_pr",
        source_id=str(pr.number), source_url=pr.url, reporter=pr.author,
    )  # fmt: skip
    changed = _numstat(repo, merge_base, head)
    paths = [c[2] for c in changed]
    diff = repo.git("diff", "--no-ext-diff", "--no-textconv", "-U3", merge_base, head)[:2_000_000]

    # A name counts if it exists after the change (new code) or before it (removed code).
    verifier = Verifier(repo, head, merge_base)
    claims: list[Claim] = []
    for claim in report.claims:
        if claim.kind is ClaimKind.BEHAVIOR:
            continue
        checked = verifier.check(claim)
        if checked.status is ClaimStatus.MISMATCH and checked.evidence.startswith(
            "not in the checked"
        ):
            checked.status = ClaimStatus.VERIFIED
            checked.evidence = "removed by this pull request"
        claims.append(checked)
    claims += _diff_claims(report.files, report.functions, paths, diff)
    issues = [_issue_claim(n, pr.issues.get(n)) for n in mentioned_issues(pr.title, pr.body)]
    claims += issues
    for number, claim in enumerate(claims, 1):
        claim.id = f"C{number}"

    added, deleted = sum(c[0] for c in changed), sum(c[1] for c in changed)
    observations = _observations(pr, changed, added, deleted, report.text)
    tests = (
        _run_tests(repo, head, config) if config.build.test and config.stages.reproduce else None
    )

    good = sum(c.status is ClaimStatus.VERIFIED for c in claims)
    checkable = [c for c in claims if c.status is not ClaimStatus.UNVERIFIABLE]
    ratio = good / len(checkable) if checkable else None
    size = 1.0 if added + deleted <= 100 else 0.5 if added + deleted <= LARGE_LINES else 0.0
    signals = [
        Signal(name="description matches", weight=40, value=ratio,
               explanation=f"{good} of {len(checkable)} checkable statements hold"),
        Signal(name="tests", weight=40,
               value=None if tests is None else float(tests.outcome is ReproOutcome.REPRODUCED),
               explanation=tests.reason if tests else "no test command is configured"),
        Signal(name="size", weight=20, value=size,
               explanation=f"+{added} −{deleted} in {len(changed)} files"),
    ]  # fmt: skip
    used = [(s.weight, s.value) for s in signals if s.value is not None]
    priority = round(100 * sum(w * v for w, v in used) / sum(w for w, _ in used))
    absent = sum(c.status is ClaimStatus.NOT_FOUND for c in claims)
    if ratio is not None and len(checkable) >= 2 and ratio < 0.5 and absent:
        state = QueueState.INVALID_CLAIMS
    elif not pr.body.strip():
        state = QueueState.NEEDS_INFO
    else:
        state = QueueState.READY
    parts = [f"{absent} of {len(checkable)} checkable statements not found" if absent
             else f"all {len(checkable)} checkable statements hold" if good == len(checkable) and checkable
             else f"{good} of {len(checkable)} checkable statements hold" if checkable
             else "the description makes no checkable statement"]  # fmt: skip
    if tests:
        parts.append(tests.reason)
    parts.append(f"+{added} −{deleted} in {len(changed)} files")
    line = "; ".join(parts)
    result = TriageResult(
        kind="pull_request",
        repo=repo.name,
        report=report,
        slopshield_version=__version__,
        verdict=Verdict(
            state=state, priority=priority, headline=line[0].upper() + line[1:], signals=signals,
            missing=[] if pr.body.strip() else ["A description of what the change does and why."],
            observations=observations,
        ),
        extra={"claims": [c.model_dump(mode="json") for c in claims], "number": pr.number,
               "files": paths[:100], "added": added, "deleted": deleted,
               "tests": tests.model_dump(mode="json") if tests else None},
    )  # fmt: skip
    result.seconds = round(time.monotonic() - started, 2)
    return result


def _numstat(repo: GitRepo, base: str, head: str) -> list[tuple[int, int, str]]:
    out = repo.git("diff", "--numstat", "--no-renames", "-z", base, head)
    rows = []
    for row in out.split("\0"):
        parts = row.split("\t", 2)
        if len(parts) == 3:
            added = int(parts[0]) if parts[0].isdigit() else 0
            deleted = int(parts[1]) if parts[1].isdigit() else 0
            rows.append((added, deleted, parts[2]))
    return rows


def _diff_claims(
    files: list[str], functions: list[str], paths: list[str], diff: str
) -> list[Claim]:
    """Does the diff touch what the description talks about?"""
    claims = []
    for name in files[:10]:
        hit = next((p for p in paths if p == name or p.endswith("/" + name)), None)
        claims.append(
            Claim(
                kind=ClaimKind.FILE, text=f"The change touches {name}", value=name,
                status=ClaimStatus.VERIFIED if hit else ClaimStatus.MISMATCH,
                evidence=hit or "not in the diff",
            )
        )  # fmt: skip
    changed_lines = "\n".join(
        ln for ln in diff.splitlines()
        if ln.startswith(("+", "-", "@@")) and not ln.startswith(("+++", "---"))
    )  # fmt: skip
    for name in functions[:15]:
        short = re.split(r"::|->|\.", name)[-1]
        if short in LIBRARY_FUNCTIONS:
            continue
        hit_line = re.search(rf"^.*\b{re.escape(short)}\b.*$", changed_lines, re.M)
        claims.append(
            Claim(
                kind=ClaimKind.SYMBOL, text=f"The change involves {name}", value=short,
                status=ClaimStatus.VERIFIED if hit_line else ClaimStatus.MISMATCH,
                evidence=hit_line.group(0).strip()[:100] if hit_line else "not in the changed lines",
            )
        )  # fmt: skip
    return claims


def _issue_claim(number: int, info: IssueInfo | None) -> Claim:
    if info is None:
        status, evidence = ClaimStatus.UNVERIFIABLE, "the issue tracker was not available"
    elif not info.exists:
        status, evidence = ClaimStatus.NOT_FOUND, "no such issue"
    else:
        status, evidence = ClaimStatus.VERIFIED, f"{info.state}: {info.title}"[:140]
    return Claim(
        kind=ClaimKind.BEHAVIOR, text=f"Issue #{number} exists", value=str(number), status=status,
        evidence=evidence,
    )  # fmt: skip


def _observations(
    pr: PullRequest, changed: list[tuple[int, int, str]], added: int, deleted: int, text: str
) -> list[str]:
    notes = []
    if _CLAIMS_FIX.search(pr.title) and not mentioned_issues(pr.title, pr.body):
        notes.append("Describes a fix but links no issue.")
    for number in {int(n) for n in _FIXES.findall(text)}:
        info = pr.issues.get(number)
        if info and info.exists and info.state == "closed":
            notes.append(f"Says it fixes #{number}, which is already closed.")
    if added + deleted > LARGE_LINES or len(changed) > LARGE_FILES:
        notes.append(f"Large change: +{added} −{deleted} lines in {len(changed)} files.")
    folders = {p.split("/")[0] for _, _, p in changed if "/" in p}
    if len(folders) >= 5:
        notes.append(f"Touches {len(folders)} top-level folders: {', '.join(sorted(folders)[:8])}.")
    code_files = [p for _, _, p in changed if re.search(r"\.(c|h|cc|cpp|py|js|ts|go|rs|java)$", p)]
    if code_files and not any(re.search(r"(^|[/_.])tests?([/_.]|$)", p) for _, _, p in changed):
        notes.append("Changes code but no tests.")
    sensitive = [p for _, _, p in changed if p.startswith(".github/") or p == "slopshield.yml"]
    if sensitive:
        notes.append(f"Changes automation or triage settings: {', '.join(sensitive[:5])}.")
    return notes


def _run_tests(repo: GitRepo, head: str, config: Config) -> ReproResult:
    """REPRODUCED here means the test command exited with 0."""
    recipe = choose_recipe(repo.files(head), config)
    skipped = ReproResult(outcome=ReproOutcome.SKIPPED, reason="")
    if recipe is None:
        skipped.reason = "tests were not run: no build recipe"
        return skipped
    try:
        engine = sandbox.find_engine(config.sandbox.allow_rootful)
    except sandbox.SandboxUnavailable as exc:
        skipped.reason = f"tests were not run: {exc}"
        return skipped
    image = config.build.image or sandbox.DEFAULT_IMAGE
    if not sandbox.image_exists(engine, image):
        skipped.reason = f"tests were not run: the image {image} is missing"
        return skipped
    limits = config.sandbox.model_copy(update={"run_timeout": config.sandbox.build_timeout})
    job = ReproJob(
        image=image, recipe=recipe.name, build=config.build.command or recipe.command,
        env=config.build.env, run=recipe.test, sandbox=limits,
    )  # fmt: skip
    result = run_job(repo, head, job, engine)
    if result.outcome is ReproOutcome.BUILD_FAILED:
        result.reason = f"tests were not run: {result.reason}"
    elif result.exit_code == 0:
        result.outcome, result.reason = ReproOutcome.REPRODUCED, "the project's tests pass"
    else:
        result.outcome = ReproOutcome.NOT_REPRODUCED
        result.reason = f"the project's tests fail (exit status {result.exit_code})"
    return result


def render_pr_card(result: TriageResult) -> str:
    from .card import STATE_LABEL, STATUS_LABEL

    verdict = result.verdict
    assert verdict is not None  # noqa: S101 - triage_pr always sets it
    claims = [Claim.model_validate(c) for c in result.extra["claims"]]
    out = [
        f"## Pull request triage: {esc(result.report.title, 140)}",
        f"**Priority {verdict.priority}/100 · {STATE_LABEL[verdict.state.value]}**",
        "",
        f"> {esc(verdict.headline, 400)}",
        "",
    ]
    out += [f"- {esc(o)}" for o in verdict.observations + verdict.missing]
    if claims:
        out += [
            "",
            "### What the description says",
            "| Statement | Status | Evidence |",
            "|---|---|---|",
        ]
        out += [
            f"| {esc(c.text, 160)} | {STATUS_LABEL[c.status]} | {code(c.evidence)} |"
            for c in claims
        ]
    tests = result.extra.get("tests")
    if tests:
        out += ["", "### Tests", esc(tests["reason"])]
        if tests["outcome"] != "reproduced":
            log = tests["run_log"] or tests["build_log"]
            if log:
                out += ["", fence(trim_log(log), "text")]
    rows = [
        f"| {esc(s.name)} | {s.weight:g} | {'not used' if s.value is None else f'{s.value:.2f}'} | "
        f"{esc(s.explanation)} |"
        for s in verdict.signals
    ]
    out += [
        "",
        "### Signals",
        "| Signal | Weight | Value (0-1) | Why |",
        "|---|---|---|---|",
        *rows,
    ]
    out += ["", "---", f"SlopShield {result.slopshield_version} · no LLM · {result.seconds:.1f} s"]
    return "\n".join(out) + "\n"
