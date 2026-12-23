"""Stage 8: a transparent priority score and queue state. Every input is shown in the card."""

from __future__ import annotations

from .config import Config
from .models import (
    ClaimStatus,
    CodeFact,
    FactKind,
    QueueState,
    ReproOutcome,
    Signal,
    TriageResult,
    Verdict,
)

_FACT_VALUE = {
    FactKind.SIZE_CHECK: 0.25,
    FactKind.FIXED_COPY: 0.1,
    FactKind.SIZE_COMMENT: 0.4,
    FactKind.CALLER_FORMAT: 0.1,
    FactKind.POC_COPY: 0.1,
    FactKind.POC_UNRELATED: 0.1,
    FactKind.FOREIGN_TRACE: 0.1,
    FactKind.TEST_CODE: 0.25,
}


def open_facts(result: TriageResult) -> list[CodeFact]:
    """Facts that still speak against the report. A reproduced crash settles all of them."""
    if result.repro and result.repro.outcome is ReproOutcome.REPRODUCED:
        return []
    return result.verification.facts if result.verification else []


def decide(
    result: TriageResult,
    config: Config,
    history: dict[str, int] | None = None,
    vouched: bool | None = None,
) -> Verdict:
    report = result.report
    weights = config.weights
    verification = result.verification
    ratio = verification.verified_ratio if verification else None
    checked = verification.checked if verification else 0
    outcome = result.repro.outcome if result.repro else ReproOutcome.SKIPPED
    candidates = result.dedup.candidates if result.dedup else []
    top = candidates[0] if candidates else None
    threshold = config.dedup.threshold

    # Severity and novelty of a claim mean little if its facts don't hold, so both are scaled by the
    # evidence for the report.
    evidence = 1.0 if outcome is ReproOutcome.REPRODUCED else 0.5 if ratio is None else ratio
    facts = open_facts(result)
    doubt = min((0.0 if f.contradicts else _FACT_VALUE[f.kind] for f in facts), default=None)
    if doubt is not None:
        evidence = min(evidence, max(doubt, 0.1))
    scaled = "" if evidence == 1.0 else f", scaled by {evidence:.2f} for the evidence"

    signals = [
        Signal(
            name="claims verified",
            weight=weights.claims,
            value=ratio,
            explanation=(
                f"{verification.count(ClaimStatus.VERIFIED)} of {checked} checkable claims hold"
                if verification and checked
                else "no checkable claims"
            ),
        ),
        Signal(
            name="code around it",
            weight=weights.code,
            value=doubt,
            explanation="; ".join(f.kind.value.replace("_", " ") for f in facts)
            or "nothing found that speaks against the report",
        ),
        Signal(
            name="reproduction",
            weight=weights.reproduction,
            value={
                ReproOutcome.REPRODUCED: 1.0,
                ReproOutcome.NOT_REPRODUCED: 0.0,
                # Real names alone show nothing. Without a proof a report can't reach the top.
                ReproOutcome.NO_POC: 0.25 * evidence,
            }.get(outcome if report.pocs or result.kind != "report" else ReproOutcome.NO_POC),
            explanation=outcome.value.replace("_", " ")
            if report.pocs or result.kind != "report"
            else "no proof of concept",
        ),
        Signal(
            name="severity draft",
            weight=weights.severity,
            value=evidence * result.severity.score / 10 if result.severity else None,
            explanation=(
                f"CVSS {result.severity.score} (draft){scaled}"
                if result.severity
                else "no severity draft"
            ),
        ),
        Signal(
            name="novelty",
            weight=weights.novelty,
            value=None if result.dedup is None else evidence * (1.0 - (top.score if top else 0.0)),
            explanation=(
                f"closest known issue scores {top.score:.2f}{scaled}"
                if top
                else f"nothing similar found{scaled}"
                if result.dedup
                else "duplicate check is off"
            ),
        ),
    ]
    present = {
        "poc": bool(report.pocs),
        "version": bool(report.versions or report.commits),
        "location": bool(report.files or report.functions),
    }
    signals.append(
        Signal(
            name="completeness",
            weight=weights.completeness,
            value=sum(present.values()) / len(present),
            explanation=", ".join(f"{k}: {'yes' if v else 'no'}" for k, v in present.items()),
        )
    )
    signals.append(_reporter_signal(weights.reporter, history or {}, vouched))

    used = [(s.weight, s.value) for s in signals if s.value is not None]
    total = sum(w for w, _ in used)
    priority = round(100 * sum(w * v for w, v in used) / total) if total else 0

    missing = _missing(result, config, present)
    observations = []
    if not report.has_summary_paragraph:
        observations.append("No short summary paragraph at the top of the report.")
    state = _state(result, config, present, ratio, checked, threshold)
    return Verdict(
        state=state,
        priority=priority,
        headline=headline(result, threshold),
        signals=signals,
        missing=missing,
        observations=observations,
    )


def _reporter_signal(weight: float, history: dict[str, int], vouched: bool | None) -> Signal:
    accepted, rejected = history.get("accepted", 0), history.get("rejected", 0)
    parts = []
    value: float | None = None
    if accepted + rejected:
        value = accepted / (accepted + rejected)
        parts.append(f"{accepted} accepted, {rejected} rejected in this project")
    if vouched is not None:
        value = float(vouched) if value is None else (value + float(vouched)) / 2
        parts.append("on the project's Vouch list" if vouched else "denounced in the Vouch list")
    return Signal(
        name="reporter history",
        weight=weight,
        value=value,
        explanation="; ".join(parts) or "no history in this project",
    )


def _missing(result: TriageResult, config: Config, present: dict[str, bool]) -> list[str]:
    text = {
        "poc": "A proof of concept: a command, script or input that shows the problem.",
        "version": "The affected version or commit.",
        "location": "The affected file or function.",
    }
    missing = [text[k] for k in config.policies.require if not present[k]]
    if config.policies.require_summary_paragraph and not result.report.has_summary_paragraph:
        missing.append(
            "A short summary in the reporter's own words at the top "
            f"(up to {config.policies.summary_max_words} words)."
        )
    if result.report.pocs and all(not p.complete for p in result.report.pocs):
        missing.append("A complete, runnable proof of concept; the report has only a fragment.")
    return missing + [f.question for f in open_facts(result)]


def _state(
    result: TriageResult,
    config: Config,
    present: dict[str, bool],
    ratio: float | None,
    checked: int,
    threshold: float,
) -> QueueState:
    outcome = result.repro.outcome if result.repro else ReproOutcome.SKIPPED
    candidates = result.dedup.candidates if result.dedup else []
    if candidates and candidates[0].score >= threshold:
        return QueueState.DUPLICATE
    if outcome is ReproOutcome.REPRODUCED:
        return QueueState.READY
    absent = result.verification.count(ClaimStatus.NOT_FOUND) if result.verification else 0
    if ratio is not None and checked >= 2 and absent and ratio < 0.5:
        return QueueState.INVALID_CLAIMS
    if outcome is ReproOutcome.NOT_REPRODUCED:
        return QueueState.NOT_REPRODUCED
    if _missing(result, config, present):
        return QueueState.NEEDS_INFO
    return QueueState.READY


def headline(result: TriageResult, threshold: float) -> str:
    """One line, built from facts only."""
    report = result.report
    repro = result.repro
    parts: list[str] = []
    if repro and repro.outcome is ReproOutcome.REPRODUCED and repro.finding:
        text = f"Reproduced: {repro.finding.detail}"
        if repro.finding.function:
            text += f" in `{repro.finding.function}()`"
        parts.append(text)
        if result.bisect and result.bisect.commit:
            since = result.bisect.first_affected_tag
            where = f"introduced in {result.bisect.commit[:10]}"
            parts.append(where + (f", first released in {since}" if since else ""))
    elif repro and repro.outcome is ReproOutcome.NOT_REPRODUCED:
        parts.append(f"Not reproduced: {repro.reason}")
    elif repro and repro.outcome is ReproOutcome.BUILD_FAILED:
        parts.append("The project did not build in the sandbox")
    verification = result.verification
    if (
        verification
        and verification.checked
        and not (repro and repro.outcome is ReproOutcome.REPRODUCED)
    ):
        bad = verification.count(ClaimStatus.NOT_FOUND)
        parts.append(
            f"{bad} of {verification.checked} checkable claims not found in the code"
            if bad
            else f"all {verification.checked} checkable claims match the code"
            if not verification.count(ClaimStatus.MISMATCH)
            else f"{verification.count(ClaimStatus.MISMATCH)} of {verification.checked} checkable "
            "claims differ from the code"
        )
    facts = open_facts(result)
    if facts:
        clean = parts and "match the code" in parts[-1]
        parts.append(f"but {facts[0].text}" if clean else facts[0].text)
    if not report.pocs and result.kind == "report":
        parts.append("no proof of concept")
    if result.dedup and result.dedup.candidates:
        best = result.dedup.candidates[0]
        if best.score >= threshold:
            parts.append(f"likely duplicate of {best.id} ({best.score:.2f})")
    line = "; ".join(parts) or "Nothing could be checked automatically"
    return line[0].upper() + line[1:]
