"""Stage 7: optional drafts. Off by default. Nothing here is ever sent or committed."""

from __future__ import annotations

import logging
import re

from .gitrepo import GitRepo
from .llm import UNTRUSTED, LlmError, PatchAnswer, Provider, ReplyAnswer
from .models import (
    ClaimKind,
    ClaimStatus,
    Drafts,
    PocKind,
    QueueState,
    ReproOutcome,
    TriageResult,
)

log = logging.getLogger("slopshield.drafts")


def make_drafts(result: TriageResult, repo: GitRepo, provider: Provider | None) -> Drafts:
    drafts = Drafts(
        reply=reply(result), regression_test=regression_test(result), advisory=advisory(result)
    )
    if provider is not None:
        try:
            drafts.reply = polish_reply(provider, result, drafts.reply or "")
            drafts.patch = patch(provider, result, repo)
        except LlmError as exc:
            log.warning("drafts fell back to templates: %s", exc)
            result.notes.append(f"LLM drafts unavailable: {exc}")
    return drafts


def reply(result: TriageResult) -> str:
    verdict = result.verdict
    repro = result.repro
    lines = ["Thank you for the report.", ""]
    if verdict and verdict.state is QueueState.DUPLICATE and result.dedup:
        best = result.dedup.candidates[0]
        lines.append(
            "It looks like the same problem as one we already know about "
            f"({'; '.join(best.reasons)}). We are confirming that and will link the two if so."
        )
    if repro and repro.outcome is ReproOutcome.REPRODUCED and repro.finding:
        where = f" at {repro.finding.location}" if repro.finding.location else ""
        lines.append(f"We reproduced it with your proof of concept: {repro.finding.detail}{where}.")
    elif repro and repro.outcome is ReproOutcome.NOT_REPRODUCED:
        ref = result.verification.ref_label if result.verification else "the version we tested"
        lines.append(
            f"We ran your proof of concept against {ref} and did not see the problem: {repro.reason}."
        )
    elif repro and repro.outcome is ReproOutcome.BUILD_FAILED:
        lines.append("We have not been able to test it yet because the build failed on our side.")
    if result.verification:
        bad = [
            c
            for c in result.verification.claims
            if c.kind is not ClaimKind.BEHAVIOR
            and c.status in (ClaimStatus.NOT_FOUND, ClaimStatus.MISMATCH)
        ]
        if bad:
            ref = result.verification.ref_label
            lines += ["", f"Some details did not match the code we checked ({ref}):"]
            for claim in bad[:6]:
                shown = re.sub(r" exists( in .*)?$", "", claim.text)
                lines.append(f"- {shown}: {claim.evidence}")
            lines.append("Could you point us to the exact code you mean?")
    if verdict and verdict.missing:
        lines += ["", "To continue we need:"] + [f"- {m}" for m in verdict.missing]
    if len(lines) == 2:
        lines.append("We are looking into it and will get back to you.")
    return "\n".join(lines)


def polish_reply(provider: Provider, result: TriageResult, template: str) -> str:
    answer = provider.ask(
        "drafts",
        "You edit replies from open-source maintainers to vulnerability reporters. Keep it polite, "
        "specific and short. Keep every fact and every request. Add no new facts, no promises, no "
        f"dates, and nothing about AI or about the reporter as a person. {UNTRUSTED}",
        f"Edit this draft:\n<draft>\n{template}\n</draft>",
        ReplyAnswer,
    )
    return answer.reply


def regression_test(result: TriageResult) -> str | None:
    repro = result.repro
    if repro is None or repro.outcome is not ReproOutcome.REPRODUCED:
        return None
    finding = repro.finding.kind if repro.finding else "the bug"
    source = next(
        (p for p in result.report.pocs if p.complete and p.kind is not PocKind.SHELL), None
    )
    if source is not None:
        mark = "#" if source.kind is PocKind.PYTHON else "//"
        return (
            f"{mark} Regression test for: {result.report.title}\n"
            f"{mark} Before the fix this ends with {finding}. After it, it must finish cleanly.\n"
            f"{mark} Build it the same way as the reproduction above.\n\n{source.content.rstrip()}\n"
        )
    return (
        f"#!/bin/sh\n# Regression test for: {result.report.title}\n"
        f"# Before the fix this ends with {finding}. After it, it must finish cleanly.\n"
        f"set -eu\n{repro.script}\n"
    )


def patch(provider: Provider, result: TriageResult, repo: GitRepo) -> str | None:
    """Only for reproduced bugs with a known location. The diff is shown, never applied."""
    repro = result.repro
    if (
        repro is None
        or repro.outcome is not ReproOutcome.REPRODUCED
        or repro.finding is None
        or not repro.finding.location
        or repro.ref is None
    ):
        return None
    path, _, number = repro.finding.location.rpartition(":")
    source = repo.text(repro.ref, path) if number.isdigit() else None
    if source is None:
        return None
    lines = source.splitlines()
    low, high = max(0, int(number) - 80), min(len(lines), int(number) + 40)
    excerpt = "\n".join(f"{i + 1}: {lines[i]}" for i in range(low, high))
    answer = provider.ask(
        "drafts",
        "You suggest the smallest correct fix for a memory-safety or logic bug, as a unified diff. "
        f"A maintainer reviews it. {UNTRUSTED}",
        f"{repro.finding.detail} at {path}:{number}.\n\n<file path={path!r}>\n{excerpt}\n</file>\n\n"
        f"Sanitizer output:\n{repro.run_log[:4000]}",
        PatchAnswer,
    )
    if not re.search(r"^@@ ", answer.diff, re.M):
        return None
    return f"# UNREVIEWED SUGGESTION. {answer.explanation}\n{answer.diff}"


def advisory(result: TriageResult) -> str | None:
    repro = result.repro
    if repro is None or repro.outcome is not ReproOutcome.REPRODUCED:
        return None
    report = result.report
    bisect = result.bisect
    if bisect and bisect.first_affected_tag:
        affected = (
            f"{bisect.first_affected_tag} to {bisect.last_affected_tag} (from bisect, check it)"
        )
    elif report.versions:
        affected = f"{', '.join(report.versions)} (as reported, not confirmed)"
    else:
        affected = "TODO"
    where = f" in `{repro.finding.function}()`" if repro.finding and repro.finding.function else ""
    parts = [
        f"# {report.title}",
        "",
        "## Summary",
        f"{(report.vuln_class or 'A bug').capitalize()}{where}. TODO: describe the effect on users.",
        "",
        "## Affected versions",
        affected,
        "",
        "## Patched versions",
        "TODO",
    ]
    if bisect and bisect.commit:
        parts += ["", f"Introduced by commit {bisect.commit}."]
    if result.severity:
        parts += ["", "## Severity (draft)", f"{result.severity.vector} ({result.severity.score})"]
        if result.severity.cwe:
            parts.append(result.severity.cwe)
    parts += ["", "## Workarounds", "TODO", "", "## Credits", report.reporter or "TODO"]
    return "\n".join(parts)
