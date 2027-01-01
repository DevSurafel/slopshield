"""Rendering a TriageResult as the Triage Card (markdown).

Report text is hostile input here. Everything taken from a report, the repository or a program's
output is escaped or fenced, so it cannot ping people, load images, hide content or fake a section.
"""

from __future__ import annotations

import re

from .models import Claim, ClaimKind, ClaimStatus, ReproOutcome, TriageResult
from .verdict import open_facts

STATUS_LABEL = {
    ClaimStatus.VERIFIED: "✅ verified",
    ClaimStatus.NOT_FOUND: "❌ not found",
    ClaimStatus.MISMATCH: "⚠️ mismatch",
    ClaimStatus.UNVERIFIABLE: "– unverifiable",
}
STATE_LABEL = {
    "ready_for_human": "Ready for human",
    "needs_info": "Needs info",
    "likely_duplicate": "Likely duplicate",
    "not_reproduced": "Not reproduced",
    "invalid_claims": "Invalid claims",
}
NEXT_STEP = {
    "ready_for_human": "Read this one. The checks that could run found nothing against it.",
    "needs_info": "Send the questions under “What to ask the reporter” before spending time on it.",
    "likely_duplicate": "Compare it with the known issue under “Duplicates”.",
    "not_reproduced": "The proof of concept did not show the bug here. See “Reproduction” for what "
    "happened, and ask for the exact version and setup.",
    "invalid_claims": "Most of the code it describes was not found. Ask where that code is, or "
    "close the report.",
}
_ZWSP = "\u200b"


def esc(text: str, limit: int = 300) -> str:
    """Escape untrusted text for one line of markdown, table cells included."""
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = re.sub(r"([\\`*_\[\]|~#!])", r"\\\1", text)
    text = re.sub(r"@(?=\w)", f"@{_ZWSP}", text)
    return re.sub(r"(?i)\b(https?|ftp|www)(://|\.)", lambda m: f"{m[1]}{_ZWSP}{m[2]}", text)


def code(text: str, limit: int = 160) -> str:
    """Untrusted text as inline code."""
    text = re.sub(r"\s+", " ", text).strip().replace("|", "¦")
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    if not text:
        return ""
    ticks = "`" * (max((len(m) for m in re.findall(r"`+", text)), default=0) + 1)
    pad = " " if "`" in text else ""
    return f"{ticks}{pad}{text}{pad}{ticks}"


def fence(text: str, lang: str = "") -> str:
    text = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", text)
    ticks = "`" * max(3, max((len(m) for m in re.findall(r"`+", text)), default=0) + 1)
    return f"{ticks}{lang}\n{text.rstrip()}\n{ticks}"


def trim_log(text: str, lines: int = 25, width: int = 200) -> str:
    # The shadow memory dump at the end of an ASan report says nothing to most readers.
    text = re.split(r"^Shadow bytes around", text, maxsplit=1, flags=re.M)[0]
    rows = [r[:width] for r in text.rstrip().splitlines()]
    if len(rows) <= lines:
        return "\n".join(rows)
    start = next(
        (i for i, r in enumerate(rows)
         if re.search(r"ERROR: \w+Sanitizer|runtime error:|Traceback|Segmentation", r)), None,
    )  # fmt: skip
    if start is not None:
        shown = rows[start : start + lines]
        more = len(rows) - start - len(shown)
        return "\n".join(shown) + (f"\n[… {more} more lines]" if more > 0 else "")
    return f"[… {len(rows) - lines} earlier lines]\n" + "\n".join(rows[-lines:])


def _details(title: str, body: str) -> str:
    return f"<details>\n<summary>{title}</summary>\n\n{body}\n\n</details>"


def _claim_order(claim: Claim) -> int:
    order = [
        ClaimStatus.NOT_FOUND,
        ClaimStatus.MISMATCH,
        ClaimStatus.VERIFIED,
        ClaimStatus.UNVERIFIABLE,
    ]
    return order.index(claim.status)


def _claims(result: TriageResult) -> list[str]:
    verification = result.verification
    if verification is None:
        return []
    checked = [c for c in verification.claims if c.kind is not ClaimKind.BEHAVIOR]
    behavior = [c for c in verification.claims if c.kind is ClaimKind.BEHAVIOR]
    out = [
        "### Claims",
        f"Checked against {code(verification.ref_label)} ({verification.ref[:12]}), "
        f"{esc(verification.ref_reason)}.",
        "",
    ]
    if checked:
        table = ["| Claim | Status | Evidence |", "|---|---|---|"]
        table += [
            f"| {esc(c.text, 160)} | {STATUS_LABEL[c.status]} | {code(c.evidence)} |"
            for c in sorted(checked, key=_claim_order)
        ]
        head, rest = table[:14], table[14:]
        out += head
        if rest:
            noun = "claim" if len(rest) == 1 else "claims"
            out += ["", _details(f"{len(rest)} more {noun}", "\n".join(table[:2] + rest))]
    else:
        out.append("The report names no file, function, version or code that can be checked.")
    if behavior:
        listed = "\n".join(f"- {esc(c.text)}" for c in behavior)
        noun = "statement" if len(behavior) == 1 else "statements"
        title = f"{len(behavior)} {noun} about behavior (not checkable statically)"
        out += ["", _details(title, listed)]
    return out


def _facts(result: TriageResult) -> list[str]:
    facts = open_facts(result)
    if not facts:
        return []
    out = ["### What the code shows", "The names are only part of it. Around the named code:"]
    out += [f"- {_headline(f.text[0].upper() + f.text[1:])} ({code(f.location)})" for f in facts]
    out.append("")
    out.append("These are facts to ask about, not proof that the report is wrong.")
    return out


def _reproduction(result: TriageResult) -> list[str]:
    repro = result.repro
    if repro is None:
        return []
    out = ["### Reproduction", f"**{repro.outcome.value.replace('_', ' ')}**: {esc(repro.reason)}"]
    if repro.outcome in (ReproOutcome.NO_POC, ReproOutcome.SKIPPED):
        return out
    if repro.finding and repro.finding.location:
        out.append(f"- Where: {code(repro.finding.location)}")
    if repro.build_command:
        out.append(f"- Build ({esc(repro.recipe)}): {code(repro.build_command)}")
    if repro.sandbox:
        out.append(f"- Sandbox: {esc(repro.sandbox)}")
    log = repro.build_log if repro.outcome is ReproOutcome.BUILD_FAILED else repro.run_log
    if log.strip():
        out += ["", fence(trim_log(log), "text")]
    if repro.log_path:
        out.append(f"Full logs: {code(repro.log_path)}")
    if repro.script:
        title = "Exact script that ran"
        if repro.adapted_by_llm:
            title += " (adapted by an LLM, check it before trusting the result)"
        out += ["", _details(title, fence(repro.script, "sh"))]
    return out


def render_card(result: TriageResult) -> str:
    verdict = result.verdict
    report = result.report
    out: list[str] = []
    if verdict:
        out += [
            f"## Triage: {esc(report.title, 140)}",
            f"**Priority {verdict.priority}/100 · {STATE_LABEL[verdict.state.value]}**",
            "",
            f"> {_headline(verdict.headline)}",
            "",
            f"**Next step:** {NEXT_STEP[verdict.state.value]}",
        ]
    out += ["", "### Summary", _headline(report.summary)]
    if verdict and verdict.observations:
        out += [""] + [f"- {esc(o)}" for o in verdict.observations]
    if result.notes:
        out += [""] + [f"- {esc(n)}" for n in result.notes]
    out += ["", *_facts(result)]
    if verdict and verdict.missing:
        out += ["", "### What to ask the reporter"] + [f"- {esc(m, 500)}" for m in verdict.missing]
    out += ["", *_claims(result)]
    out += ["", *_reproduction(result)]

    if result.dedup is not None:
        out += ["", "### Duplicates"]
        if result.dedup.candidates:
            out += ["| Known issue | Score | Why |", "|---|---|---|"]
            for item in result.dedup.candidates:
                label = f"{esc(item.id)} {esc(item.title, 90)}"
                if item.url and re.fullmatch(r"https://[\w./#?=&%-]+", item.url):
                    label = f"[{esc(item.id)}]({item.url}) {esc(item.title, 90)}"
                out.append(f"| {label} | {item.score:.2f} | {esc('; '.join(item.reasons))} |")
        else:
            out.append("Nothing similar found.")
        out.append(
            f"\nCompared with {result.dedup.compared} known issues ({result.dedup.embedder})."
        )
        out += [f"- {esc(n)}" for n in result.dedup.notes]

    if result.bisect is not None:
        out += ["", "### Bisect"]
        bisect = result.bisect
        if bisect.commit:
            out.append(
                f"- Introduced by {code(bisect.commit[:12])} {esc(bisect.subject or '')} "
                f"({esc((bisect.author_date or '')[:10])})"
            )
            if bisect.first_affected_tag:
                out.append(
                    f"- Releases affected: {code(bisect.first_affected_tag)} to "
                    f"{code(bisect.last_affected_tag or '')} ({len(bisect.affected_tags)} tags)"
                )
            else:
                out.append("- Not in any release tag.")
            out.append(f"- Confidence: {bisect.confidence}, {bisect.steps} revisions tested")
        else:
            out.append(esc(bisect.reason))
        out += [f"- {esc(n)}" for n in bisect.notes]

    if result.severity is not None:
        draft = result.severity
        rows = "\n".join(f"- **{esc(k)}**: {esc(v)}" for k, v in draft.rationale.items())
        out += [
            "",
            "### Severity (draft for the maintainer)",
            f"CVSS v4.0 **{draft.score} ({draft.rating})** {code(draft.vector)}"
            + (f" · {draft.cwe}" if draft.cwe else "")
            + f" · source: {esc(draft.source)}",
            "",
            _details("Why each metric", rows),
        ]

    if result.drafts:
        parts = [
            ("Draft reply to the reporter", result.drafts.reply, ""),
            ("Draft regression test", result.drafts.regression_test, ""),
            ("Draft patch (UNREVIEWED, never applied automatically)", result.drafts.patch, "diff"),
            ("Draft security advisory", result.drafts.advisory, "markdown"),
        ]
        shown = [_details(t, fence(b, lang)) for t, b, lang in parts if b]
        if shown:
            out += ["", "### Drafts", *shown]

    if verdict:
        rows = "\n".join(
            f"| {esc(s.name)} | {s.weight:g} | "
            f"{'not used' if s.value is None else f'{s.value:.2f}'} | {esc(s.explanation)} |"
            for s in verdict.signals
        )
        out += [
            "",
            _details(
                "How the priority was calculated",
                "| Signal | Weight | Value (0-1) | Why |\n|---|---|---|---|\n"
                + rows
                + "\n\nPriority is the weighted average of the signals that have a value.",
            ),
        ]
    if result.llm is None:
        models = "no LLM"
    else:
        models = f"{result.llm.provider} LLM {result.llm.model} ({result.llm.location}) for " + (
            ", ".join(result.llm.purposes) or "nothing"
        )
    out += [
        "",
        "---",
        f"SlopShield {result.slopshield_version} · {esc(models)} · {result.seconds:.1f} s"
        + (f" · id {result.id}" if result.id else ""),
    ]
    text = "\n".join(out)
    return re.sub(r"\n{3,}", "\n\n", text).strip() + "\n"


def _esc_keep(text: str) -> str:
    """Escape, but keep the spaces at both ends."""
    left = " " if text[:1].isspace() else ""
    right = " " if text[-1:].isspace() and text.strip() else ""
    return f"{left}{esc(text, 1200)}{right}"


def _headline(text: str) -> str:
    """Text of ours that holds names from the report inside backticks."""
    parts = re.split(r"(`[^`]*`)", text)
    return "".join(code(p.strip("`")) if p.startswith("`") else _esc_keep(p) for p in parts)
