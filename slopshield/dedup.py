"""Stage 3: find earlier reports and public advisories about the same bug."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

import numpy as np

from .embeddings import Embedder, similarity
from .intake import LIBRARY_FUNCTIONS, parse_report
from .models import DedupResult, DuplicateCandidate, Finding, ParsedReport

TEXT_WEIGHT = 0.55
FUNCTION_WEIGHT = 0.20
FILE_WEIGHT = 0.15
CWE_WEIGHT = 0.10


@dataclass
class KnownIssue:
    """One entry to compare against, whatever system it came from."""

    source: str
    id: str
    title: str
    text: str
    url: str | None = None
    files: list[str] = field(default_factory=list)
    functions: list[str] = field(default_factory=list)
    cwe: str | None = None
    cluster_id: str | None = None
    crash: str | None = None
    introduced: str | None = None
    parsed: bool = False

    def fill(self) -> None:
        if self.parsed:
            return
        report = parse_report(self.text or self.title, title=self.title)
        self.files = self.files or report.files
        self.functions = self.functions or report.functions
        self.cwe = self.cwe or report.cwe
        self.parsed = True


def _names(functions: list[str]) -> set[str]:
    short = {re.split(r"::|->|\.", f)[-1] for f in functions}
    return {f for f in short if f not in LIBRARY_FUNCTIONS}


def _bases(files: list[str]) -> set[str]:
    return {f.rsplit("/", 1)[-1].lower() for f in files}


def comparison_text(title: str, text: str) -> str:
    """Title twice, then the start of the body with long code trimmed."""
    body = re.sub(r"```.*?```", " ", text, flags=re.S)
    return f"{title}\n{title}\n{body[:4000]}"


def structural(report: ParsedReport, issue: KnownIssue) -> tuple[float, list[str]]:
    reasons: list[str] = []
    score = 0.0
    functions = _names(report.functions) & _names(issue.functions)
    if functions:
        score += FUNCTION_WEIGHT
        reasons.append(f"same function ({', '.join(sorted(functions)[:3])})")
    files = _bases(report.files) & _bases(issue.files)
    if files:
        score += FILE_WEIGHT
        reasons.append(f"same file ({', '.join(sorted(files)[:3])})")
    if report.cwe and report.cwe == issue.cwe:
        score += CWE_WEIGHT
        reasons.append(f"same {report.cwe}")
    return score, reasons


def crash_key(finding: Finding | None) -> str | None:
    """Identifies a crash across reports: what happened and in which project function."""
    if finding is None or not finding.in_project:
        return None
    place = finding.function or finding.location
    return f"{finding.kind} in {place}" if place else None


def add_runtime_matches(
    result: DedupResult,
    known: list[KnownIssue],
    crash: str | None,
    introduced: str | None,
    threshold: float,
) -> None:
    """Raise the score of earlier reports that crashed in the same place or that bisect traced to
    the same commit. This finds duplicates that share no wording at all."""
    for issue in known:
        reasons = []
        score = 0.0
        if crash and issue.crash == crash:
            reasons.append(f"same crash ({crash})")
            score = 0.9
        if introduced and issue.introduced == introduced:
            reasons.append(f"same introducing commit ({introduced[:10]})")
            score = 0.97 if score else 0.75
        if not reasons:
            continue
        entry = next(
            (c for c in result.candidates if (c.source, c.id) == (issue.source, issue.id)), None
        )
        if entry is None:
            entry = DuplicateCandidate(
                source=issue.source, id=issue.id, title=issue.title, url=issue.url, score=0,
                text_similarity=0,
            )  # fmt: skip
            result.candidates.append(entry)
        entry.score = max(entry.score, score)
        entry.reasons = reasons + entry.reasons
    result.candidates.sort(key=lambda c: -c.score)
    del result.candidates[5:]
    if result.candidates and result.candidates[0].score >= threshold:
        best = result.candidates[0]
        match = next((k for k in known if (k.source, k.id) == (best.source, best.id)), None)
        result.cluster_id = (match and match.cluster_id) or f"{best.source}:{best.id}"


def find_duplicates(
    report: ParsedReport,
    known: list[KnownIssue],
    embedder: Embedder,
    *,
    threshold: float = 0.72,
    top: int = 5,
    floor: float = 0.25,
) -> DedupResult:
    result = DedupResult(compared=len(known), embedder=embedder.name)
    if not known:
        return result
    for issue in known:
        issue.fill()
    texts = [comparison_text(report.title, report.text)]
    texts += [comparison_text(k.title, k.text) for k in known]
    vectors = embedder.embed(texts)
    text_scores = similarity(vectors[0], vectors[1:])
    scored: list[tuple[float, float, KnownIssue, list[str]]] = []
    for issue, text_score in zip(known, text_scores, strict=True):
        extra, reasons = structural(report, issue)
        value = float(text_score)
        # Near-identical wording is enough by itself, even with no function or file named.
        score = max(TEXT_WEIGHT * value + extra, value if value >= 0.9 else 0.0)
        if value >= 0.5:
            reasons.append(f"similar wording ({value:.2f})")
        scored.append((min(score, 1.0), value, issue, reasons))
    order = np.argsort([-s[0] for s in scored], kind="stable")
    for position in order[:top]:
        score, value, issue, reasons = scored[int(position)]
        if score < floor:
            break
        result.candidates.append(
            DuplicateCandidate(
                source=issue.source,
                id=issue.id,
                title=issue.title,
                url=issue.url,
                score=round(score, 3),
                text_similarity=round(value, 3),
                reasons=reasons or ["weak overlap in wording"],
            )
        )
        if score >= threshold and result.cluster_id is None:
            result.cluster_id = issue.cluster_id or f"{issue.source}:{issue.id}"
    return result
