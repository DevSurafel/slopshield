"""Stage 6: a CVSS v4.0 vector to start from. Always a draft for the maintainer.

Metrics: https://www.first.org/cvss/v4.0/specification-document
Scores come from the ``cvss`` library (Red Hat Product Security), which implements v4.0.
"""

from __future__ import annotations

import re

from cvss import CVSS4
from cvss.exceptions import CVSS4Error

from .models import ParsedReport, ReproOutcome, ReproResult, SeverityDraft
from .vulnclass import CLASSES

BASE = ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA")

# Impact (VC, VI, VA) that is usual for a class when the report shows nothing more specific.
_IMPACT: dict[str, tuple[str, str, str]] = {
    "use-after-free": ("L", "L", "H"),
    "double-free": ("L", "L", "H"),
    "stack-overflow": ("L", "H", "H"),
    "heap-overflow": ("L", "H", "H"),
    "out-of-bounds-write": ("L", "H", "H"),
    "out-of-bounds-read": ("L", "N", "L"),
    "buffer-overflow": ("L", "L", "H"),
    "null-dereference": ("N", "N", "H"),
    "integer-overflow": ("N", "L", "L"),
    "format-string": ("L", "L", "H"),
    "memory-leak": ("N", "N", "L"),
    "recursion": ("N", "N", "H"),
    "infinite-loop": ("N", "N", "H"),
    "redos": ("N", "N", "H"),
    "denial-of-service": ("N", "N", "H"),
    "sql-injection": ("H", "H", "L"),
    "command-injection": ("H", "H", "H"),
    "code-injection": ("H", "H", "H"),
    "deserialization": ("H", "H", "H"),
    "xss": ("N", "N", "N"),
    "path-traversal": ("H", "N", "N"),
    "ssrf": ("L", "N", "N"),
    "csrf": ("N", "L", "N"),
    "request-smuggling": ("L", "L", "N"),
    "race-condition": ("L", "L", "L"),
    "certificate-validation": ("H", "H", "N"),
    "information-leak": ("H", "N", "N"),
}


def score_vector(vector: str) -> tuple[float, str]:
    """(score, rating). Raises ValueError if the vector is not valid CVSS v4.0."""
    try:
        parsed = CVSS4(vector)
    except CVSS4Error as exc:
        raise ValueError(f"not a valid CVSS v4.0 vector: {exc}") from exc
    return float(parsed.base_score), str(parsed.severity)


def draft_severity(report: ParsedReport, repro: ReproResult | None = None) -> SeverityDraft | None:
    """A rule-based draft, or None when the vulnerability class is not known."""
    cls = next((c for c in CLASSES if c.title == report.vuln_class), None)
    if cls is None:
        return None
    text = f"{report.title}\n{report.text}"
    why: dict[str, str] = {}

    if re.search(r"(?i)\bphysical(ly)? access", text):
        av, why["AV"] = "P", "P: the report mentions physical access"
    elif re.search(
        r"(?i)\bremote|\bserver\b|\bnetwork|\bHTTP|\bURL\b|redirect|\bclient connects", text
    ):
        av, why["AV"] = "N", "N: the report describes input that arrives over a network"
    else:
        av, why["AV"] = "L", "L: nothing in the report says the input arrives over a network"

    ac, why["AC"] = "L", "L: the report describes no defense that has to be defeated first"
    if cls.key == "race-condition" or re.search(r"(?i)man[- ]in[- ]the[- ]middle|\bMITM\b", text):
        at, why["AT"] = "P", "P: needs a race to be won or a position on the network path"
    elif re.search(r"(?i)non-default|only (if|when)|must be (enabled|configured|built)", text):
        at, why["AT"] = "P", "P: the report names a condition that is not always present"
    else:
        at, why["AT"] = "N", "N: no special deployment condition is named"
    if re.search(r"(?i)\badmin(istrator)? (user|account|priv|access|role)|requires? root", text):
        pr, why["PR"] = "H", "H: the report mentions administrator rights"
    elif re.search(r"(?i)(?<!un)authenticated (user|attacker)|logged[- ]in user|low[- ]priv", text):
        pr, why["PR"] = "L", "L: the report mentions a signed-in user"
    else:
        pr, why["PR"] = "N", "N: no account is mentioned"
    if cls.key == "xss" or re.search(r"(?i)\b(victim|user) (opens?|visits?|clicks?|loads?)", text):
        ui, why["UI"] = "A", "A: a user has to open or click something"
    elif av == "L":
        ui, why["UI"] = "P", "P: someone has to run the program on the input"
    else:
        ui, why["UI"] = "N", "N: no user action is described"

    vc, vi, va = _IMPACT[cls.key]
    sc, si, sa = ("L", "L", "N") if cls.key == "xss" else ("N", "N", "N")
    basis = f"usual for {cls.title}; not derived from this report"
    if repro and repro.outcome is ReproOutcome.REPRODUCED and repro.finding:
        basis = f"usual for {cls.title}; a crash was reproduced, anything beyond that was not"
    why["VC"], why["VI"], why["VA"] = f"{vc}: {basis}", f"{vi}: {basis}", f"{va}: {basis}"
    subsequent = (
        "a script runs in the user's browser"
        if cls.key == "xss"
        else "no effect on other systems is shown"
    )
    why["SC"], why["SI"], why["SA"] = (f"{v}: {subsequent}" for v in (sc, si, sa))

    values = (av, ac, at, pr, ui, vc, vi, va, sc, si, sa)
    vector = "CVSS:4.0/" + "/".join(f"{m}:{v}" for m, v in zip(BASE, values, strict=True))
    score, rating = score_vector(vector)
    return SeverityDraft(
        vector=vector,
        score=score,
        rating=rating,
        cwe=report.cwe,
        rationale=why,
        source="rules",
    )
