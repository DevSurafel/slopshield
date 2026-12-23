"""Data passed between pipeline stages. Every stage consumes and produces these."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class ClaimKind(StrEnum):
    FILE = "file"
    SYMBOL = "symbol"
    LINE = "line"
    SNIPPET = "snippet"
    VERSION = "version"
    COMMIT = "commit"
    OPTION = "option"
    BEHAVIOR = "behavior"


class ClaimStatus(StrEnum):
    VERIFIED = "verified"
    NOT_FOUND = "not_found"
    MISMATCH = "mismatch"
    UNVERIFIABLE = "unverifiable"


class Claim(BaseModel):
    id: str = ""
    kind: ClaimKind
    text: str
    value: str
    file: str | None = None
    function: str | None = None
    line: int | None = None
    line_end: int | None = None
    status: ClaimStatus = ClaimStatus.UNVERIFIABLE
    evidence: str = ""
    from_trace: bool = False
    """Taken from a pasted stack trace, which also lists files of the reporter's test program."""


class PocKind(StrEnum):
    C = "c"
    CPP = "cpp"
    PYTHON = "python"
    JAVASCRIPT = "javascript"
    GO = "go"
    RUST = "rust"
    JAVA = "java"
    SHELL = "shell"


class Poc(BaseModel):
    kind: PocKind
    content: str
    filename: str
    complete: bool = True
    """False for a fragment (for example C without main) that needs adapting before it can run."""


class LineRef(BaseModel):
    file: str
    line: int
    line_end: int | None = None


class TraceFrame(BaseModel):
    function: str
    file: str
    line: int


class ParsedReport(BaseModel):
    title: str
    text: str
    summary: str = ""
    source: str = "cli"
    source_id: str | None = None
    source_url: str | None = None
    reporter: str | None = None
    vuln_class: str | None = None
    cwe: str | None = None
    cwe_stated: bool = False
    component: str | None = None
    files: list[str] = Field(default_factory=list)
    functions: list[str] = Field(default_factory=list)
    lines: list[LineRef] = Field(default_factory=list)
    versions: list[str] = Field(default_factory=list)
    commits: list[str] = Field(default_factory=list)
    options: list[str] = Field(default_factory=list)
    snippets: list[str] = Field(default_factory=list)
    pocs: list[Poc] = Field(default_factory=list)
    trace: list[TraceFrame] = Field(default_factory=list)
    environment: list[str] = Field(default_factory=list)
    impact: str | None = None
    has_summary_paragraph: bool = False
    claims: list[Claim] = Field(default_factory=list)
    extraction: str = "heuristic"


class FactKind(StrEnum):
    SIZE_CHECK = "size_check"
    FIXED_COPY = "fixed_copy"
    SIZE_COMMENT = "size_comment"
    CALLER_FORMAT = "caller_format"
    POC_COPY = "poc_copy"
    POC_UNRELATED = "poc_unrelated"
    FOREIGN_TRACE = "foreign_trace"
    TEST_CODE = "test_code"


class CodeFact(BaseModel):
    """Something in the code or the proof of concept that speaks against the report."""

    kind: FactKind
    text: str
    location: str
    question: str
    contradicts: bool = False
    """The report says the opposite, for example that there is no size check."""


class VerificationResult(BaseModel):
    ref: str
    ref_label: str
    ref_reason: str
    fallback_ref: str | None = None
    claims: list[Claim] = Field(default_factory=list)
    facts: list[CodeFact] = Field(default_factory=list)

    def count(self, status: ClaimStatus) -> int:
        return sum(c.status is status for c in self.claims)

    @property
    def checked(self) -> int:
        return sum(c.status is not ClaimStatus.UNVERIFIABLE for c in self.claims)

    @property
    def verified_ratio(self) -> float | None:
        """Verified share of the claims that could be checked. A mismatch counts as half."""
        if not self.checked:
            return None
        good = self.count(ClaimStatus.VERIFIED) + 0.5 * self.count(ClaimStatus.MISMATCH)
        return good / self.checked


class DuplicateCandidate(BaseModel):
    source: str
    id: str
    title: str
    url: str | None = None
    score: float
    text_similarity: float
    reasons: list[str] = Field(default_factory=list)


class DedupResult(BaseModel):
    candidates: list[DuplicateCandidate] = Field(default_factory=list)
    compared: int = 0
    embedder: str = ""
    cluster_id: str | None = None
    notes: list[str] = Field(default_factory=list)


class ReproOutcome(StrEnum):
    REPRODUCED = "reproduced"
    NOT_REPRODUCED = "not_reproduced"
    BUILD_FAILED = "build_failed"
    NO_POC = "no_poc"
    SKIPPED = "skipped"


class Finding(BaseModel):
    """What the reproduction oracle observed."""

    kind: str
    detail: str
    function: str | None = None
    location: str | None = None
    in_project: bool = False


class ReproResult(BaseModel):
    outcome: ReproOutcome
    reason: str
    ref: str | None = None
    script: str = ""
    adapted_by_llm: bool = False
    build_command: str = ""
    recipe: str = ""
    finding: Finding | None = None
    exit_code: int | None = None
    build_log: str = ""
    run_log: str = ""
    log_path: str | None = None
    sandbox: str = ""
    seconds: float = 0.0


class BisectResult(BaseModel):
    ran: bool = False
    reason: str = ""
    commit: str | None = None
    subject: str | None = None
    author_date: str | None = None
    first_affected_tag: str | None = None
    last_affected_tag: str | None = None
    affected_tags: list[str] = Field(default_factory=list)
    confidence: str = "none"
    notes: list[str] = Field(default_factory=list)
    steps: int = 0
    seconds: float = 0.0


class SeverityDraft(BaseModel):
    vector: str
    score: float
    rating: str
    cwe: str | None = None
    rationale: dict[str, str] = Field(default_factory=dict)
    source: str = "heuristic"


class Drafts(BaseModel):
    reply: str | None = None
    regression_test: str | None = None
    patch: str | None = None
    advisory: str | None = None


class QueueState(StrEnum):
    READY = "ready_for_human"
    NEEDS_INFO = "needs_info"
    DUPLICATE = "likely_duplicate"
    NOT_REPRODUCED = "not_reproduced"
    INVALID_CLAIMS = "invalid_claims"


class Signal(BaseModel):
    name: str
    weight: float
    value: float | None
    explanation: str


class Verdict(BaseModel):
    state: QueueState
    priority: int
    headline: str
    signals: list[Signal] = Field(default_factory=list)
    missing: list[str] = Field(default_factory=list)
    observations: list[str] = Field(default_factory=list)


class LlmUse(BaseModel):
    provider: str
    model: str
    location: str
    purposes: list[str] = Field(default_factory=list)


class TriageResult(BaseModel):
    id: str = ""
    kind: str = "report"
    repo: str
    report: ParsedReport
    verification: VerificationResult | None = None
    dedup: DedupResult | None = None
    repro: ReproResult | None = None
    bisect: BisectResult | None = None
    severity: SeverityDraft | None = None
    drafts: Drafts | None = None
    verdict: Verdict | None = None
    llm: LlmUse | None = None
    extra: dict[str, Any] = Field(default_factory=dict)
    notes: list[str] = Field(default_factory=list)
    seconds: float = 0.0
    slopshield_version: str = ""
