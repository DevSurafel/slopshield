"""Stage 2: check every claim against the source. Nothing from the project is executed."""

from __future__ import annotations

import re
from collections import Counter

from rapidfuzz import fuzz

from .gitrepo import GitRepo
from .intake import LIBRARY_FUNCTIONS, described_text
from .models import Claim, ClaimKind, ClaimStatus, ParsedReport, VerificationResult
from .symbols import Definition, find_definition, language_of

LINE_TOLERANCE = 25
SNIPPET_MATCH = 85.0
SNIPPET_PARTIAL = 60.0

Outcome = tuple[ClaimStatus, str]


def choose_ref(repo: GitRepo, report: ParsedReport, ref: str | None = None) -> tuple[str, str, str]:
    """(sha, label, reason) of the revision to check the claims against."""
    if ref is not None:
        sha = repo.resolve(ref) or (
            repo.resolve(tag) if (tag := repo.tag_for_version(ref)) else None
        )
        if sha is None:
            raise ValueError(f"the ref {ref!r} does not exist in {repo.name}")
        return sha, ref, "chosen with --ref"
    for commit in report.commits:
        if sha := repo.resolve(commit):
            return sha, commit[:12], "commit named in the report"
    tags = [t for v in report.versions if (t := repo.tag_for_version(v))]
    if tags:
        newest = max(tags, key=repo.release_tags.index)
        sha = repo.resolve(newest)
        if sha:
            return sha, newest, "newest version named in the report"
    latest = repo.latest_release()
    if latest and (sha := repo.resolve(latest)):
        return sha, latest, "latest release (the report names no version that exists)"
    head = repo.default_ref()
    sha = repo.resolve(head)
    assert sha is not None  # noqa: S101 - default_ref only returns refs that resolve
    return sha, head, "default branch (no release tags)"


class Verifier:
    def __init__(self, repo: GitRepo, ref: str, fallback: str | None = None) -> None:
        self.repo = repo
        self.ref = ref
        self.fallback = fallback if fallback != ref else None

    def check(self, claim: Claim) -> Claim:
        handler = {
            ClaimKind.FILE: self._file,
            ClaimKind.SYMBOL: self._symbol,
            ClaimKind.LINE: self._line,
            ClaimKind.SNIPPET: self._snippet,
            ClaimKind.VERSION: self._version,
            ClaimKind.COMMIT: self._commit,
            ClaimKind.OPTION: self._option,
        }.get(claim.kind)
        if handler is None:
            return claim.model_copy(
                update={
                    "status": ClaimStatus.UNVERIFIABLE,
                    "evidence": "needs reproduction or human review",
                }
            )
        status, evidence = handler(claim, self.ref)
        if status is ClaimStatus.NOT_FOUND and self.fallback:
            later, where = handler(claim, self.fallback)
            if later is ClaimStatus.VERIFIED:
                status = ClaimStatus.MISMATCH
                evidence = f"not in the checked version, but on the default branch: {where}"
        return claim.model_copy(update={"status": status, "evidence": evidence})

    # -- paths -------------------------------------------------------------------------------

    def locate(self, path: str, ref: str) -> tuple[str | None, bool]:
        """(real path, exact). Absolute paths from stack traces match by their longest suffix."""
        path = path.removeprefix("./").lstrip("/")
        if self.repo.has_file(ref, path):
            return path, True
        parts = path.split("/")
        for start in range(1, len(parts)):
            suffix = "/".join(parts[start:])
            if start < len(parts) - 1 and self.repo.has_file(ref, suffix):
                return suffix, True
        same = [f for f in self.repo.files(ref) if f == parts[-1] or f.endswith("/" + parts[-1])]
        if len(parts) == 1 and same:
            return min(same, key=len), True
        within = [f for f in same if f.endswith("/" + path)]
        if within:
            return min(within, key=len), True
        return (min(same, key=len), False) if same else (None, False)

    def _file(self, claim: Claim, ref: str) -> Outcome:
        found, exact = self.locate(claim.value, ref)
        if found is None:
            if "/" not in claim.value and re.search(r"\.(txt|json|ya?ml|md|toml|in)$", claim.value):
                return ClaimStatus.UNVERIFIABLE, "may be a data file of the reporter's"
            return ClaimStatus.NOT_FOUND, "no match"
        if exact:
            return ClaimStatus.VERIFIED, found
        return ClaimStatus.MISMATCH, f"no such path; a file with that name is at {found}"

    # -- symbols -----------------------------------------------------------------------------

    def define(
        self, name: str, ref: str, prefer: str | None = None
    ) -> tuple[str, Definition] | None:
        paths = [h[0] for h in self.repo.grep(ref, name) if language_of(h[0])]
        counts = Counter(paths)
        order = sorted(counts, key=lambda p: (p != prefer, is_test(p), p.endswith(".h"), p))
        best: tuple[str, Definition] | None = None
        for path in order[:80]:
            source = self.repo.show(ref, path)
            hit = find_definition(path, source, name) if source else None
            if hit is None:
                continue
            if path == prefer or hit.kind in ("function", "method", "class", "macro"):
                return path, hit
            best = best or (path, hit)
        return best

    def _symbol(self, claim: Claim, ref: str) -> Outcome:
        name = claim.value
        where, _ = self.locate(claim.file, ref) if claim.file else (None, False)
        if name in LIBRARY_FUNCTIONS:
            paths = [where] if where else None
            hits = self.repo.grep(ref, name, paths=paths, code=True, limit=5)
            if hits:
                return ClaimStatus.VERIFIED, f"used at {hits[0][0]}:{hits[0][1]}"
            # Projects wrap these: Curl_strdup(), xmalloc(), g_free().
            hits = self.repo.grep(ref, f"{name}(", paths=paths, code=True, word=False, limit=5)
            if hits:
                return (
                    ClaimStatus.VERIFIED,
                    f"used at {hits[0][0]}:{hits[0][1]}, through a wrapper",
                )
            if claim.file and where is None:
                return ClaimStatus.NOT_FOUND, f"no match; {claim.file} does not exist"
            return ClaimStatus.NOT_FOUND, f"not used in {where or 'the project'}"
        found = self.define(name, ref, where)
        if found:
            path, hit = found
            place = f"{path}:{hit.start} ({hit.kind})"
            if claim.file and path != where:
                if where and self.repo.grep(ref, name, paths=[where], limit=1):
                    return ClaimStatus.VERIFIED, f"used in {where}, defined at {place}"
                return ClaimStatus.MISMATCH, f"not in {claim.file}; defined at {place}"
            return ClaimStatus.VERIFIED, place
        hits = self.repo.grep(ref, name, limit=20)
        code = [h for h in hits if language_of(h[0])]
        if code:
            return (
                ClaimStatus.VERIFIED,
                f"referenced at {code[0][0]}:{code[0][1]}, not defined here",
            )
        if hits:
            return ClaimStatus.MISMATCH, f"only mentioned in {hits[0][0]}:{hits[0][1]}, not in code"
        return ClaimStatus.NOT_FOUND, "no match"

    # -- lines and snippets --------------------------------------------------------------------

    def _line(self, claim: Claim, ref: str) -> Outcome:
        path, exact = self.locate(claim.file or "", ref)
        if path is None or not exact:
            return ClaimStatus.NOT_FOUND, f"{claim.file} does not exist"
        text = self.repo.text(ref, path)
        if text is None:
            return ClaimStatus.UNVERIFIABLE, "file is too large to read"
        total = text.count("\n") + (not text.endswith("\n"))
        line = claim.line or 0
        if line < 1 or line > total:
            return ClaimStatus.MISMATCH, f"{path} has only {total} lines"
        shown = text.splitlines()[line - 1].strip()[:80]
        if claim.function:
            source = self.repo.show(ref, path)
            hit = find_definition(path, source, claim.function) if source else None
            if hit and not (hit.start - LINE_TOLERANCE <= line <= hit.end + LINE_TOLERANCE):
                return (
                    ClaimStatus.MISMATCH,
                    f"{claim.function} is at {path}:{hit.start}-{hit.end}, not line {line}",
                )
            if hit is None and not self.repo.grep(ref, claim.function, paths=[path], limit=1):
                return ClaimStatus.MISMATCH, f"{claim.function} does not appear in {path}"
        return ClaimStatus.VERIFIED, f"{path}:{line}: {shown}" if shown else f"{path}:{line}"

    def _snippet(self, claim: Claim, ref: str) -> Outcome:
        wanted = [_squash(ln) for ln in claim.value.splitlines()]
        wanted = [w for w in wanted if len(w) > 3]
        if not wanted:
            return ClaimStatus.UNVERIFIABLE, "nothing distinctive to search for"
        paths: Counter[str] = Counter()
        if claim.file and (located := self.locate(claim.file, ref)[0]):
            paths[located] += 100
        tokens = Counter(re.findall(r"[A-Za-z_]\w{4,}", claim.value))
        for token in sorted(tokens, key=len, reverse=True)[:6]:
            for path in {h[0] for h in self.repo.grep(ref, token, limit=200)}:
                paths[path] += len(token)
        best = (0.0, "", 0)
        for path, _ in paths.most_common(12):
            text = self.repo.text(ref, path)
            if text is None:
                continue
            score, line = _best_window(wanted, text.splitlines())
            if score > best[0]:
                best = (score, path, line)
            if score >= 99:
                break
        score, path, line = best
        if score >= SNIPPET_MATCH:
            return ClaimStatus.VERIFIED, f"{path}:{line} ({score:.0f}% similar)"
        if score >= SNIPPET_PARTIAL:
            return ClaimStatus.MISMATCH, f"closest code is {path}:{line} ({score:.0f}% similar)"
        return ClaimStatus.NOT_FOUND, "no similar code"

    # -- versions, commits, options --------------------------------------------------------------

    def _version(self, claim: Claim, ref: str) -> Outcome:
        if not self.repo.tags:
            return ClaimStatus.UNVERIFIABLE, "the repository has no tags"
        tag = self.repo.tag_for_version(claim.value)
        return (
            (ClaimStatus.VERIFIED, f"tag {tag}") if tag else (ClaimStatus.NOT_FOUND, "no such tag")
        )

    def _commit(self, claim: Claim, ref: str) -> Outcome:
        sha = self.repo.resolve(claim.value)
        if sha is None:
            return ClaimStatus.NOT_FOUND, "no such commit"
        return ClaimStatus.VERIFIED, f"{sha[:12]} {self.repo.commit_info(sha)[2][:60]}"

    def _option(self, claim: Claim, ref: str) -> Outcome:
        needle = claim.value
        hits = [h for h in self.repo.grep(ref, needle, limit=60) if _whole(needle, h[2])]
        if not hits and needle.startswith("--"):
            # Option tables often hold the name without dashes, as in {"max-time", ...}.
            bare = needle[2:].removeprefix("no-")
            hits = [
                h for h in self.repo.grep(ref, bare, limit=200) if re.search(
                    rf"[\"']{re.escape(bare)}[\"':=]", h[2])
            ]  # fmt: skip
        if not hits and not needle.startswith("--"):
            # READ_ANDX is written SMB_COM_READ_ANDX in the code.
            for path, line, text in self.repo.grep(ref, needle, word=False, code=True, limit=5):
                longer = re.search(rf"\w*{re.escape(needle)}\w*", text)
                if longer:
                    return ClaimStatus.VERIFIED, f"{path}:{line}, as {longer.group(0)}"
        if not hits:
            return ClaimStatus.NOT_FOUND, "no match in code or docs"
        code = [h for h in hits if language_of(h[0]) and not is_test(h[0])]
        path, line, _ = (code or hits)[0]
        return ClaimStatus.VERIFIED, f"{path}:{line}"


def is_test(path: str) -> bool:
    return bool(
        re.search(r"(^|/)(tests?|testing|spec|examples?|fuzz(ing)?|bench\w*)(/|$)|(^|/)test_", path)
    )


def _whole(needle: str, line: str) -> bool:
    return re.search(rf"(?<![\w-]){re.escape(needle)}(?![\w-])", line) is not None


def _squash(line: str) -> str:
    line = re.sub(r"/\*.*?\*/|//.*$", "", line)
    return re.sub(r"\s+", "", line)


def _best_window(wanted: list[str], lines: list[str]) -> tuple[float, int]:
    """Best alignment of the quoted lines against the file: each quoted line must have a similar
    line close to where the best-matching quoted line was found."""
    squashed = [_squash(ln) for ln in lines]
    index: dict[str, list[int]] = {}
    for number, value in enumerate(squashed):
        if len(value) > 3:
            index.setdefault(value, []).append(number)
    anchors: list[tuple[int, int]] = []
    for position, value in enumerate(wanted):
        anchors += [(n, position) for n in index.get(value, [])[:8]]
    if not anchors:
        longest = max(range(len(wanted)), key=lambda i: len(wanted[i]))
        scored = [
            (fuzz.ratio(wanted[longest], value), number)
            for number, value in enumerate(squashed)
            if value
        ]
        anchors = [(n, longest) for s, n in sorted(scored, reverse=True)[:3] if s >= 60]
    best = (0.0, 0)
    weight = sum(len(w) for w in wanted)
    for number, position in anchors[:40]:
        low = max(0, number - position - 5)
        window = [s for s in squashed[low : low + len(wanted) + 15] if s]
        if not window:
            continue
        total = sum(len(w) * max(fuzz.ratio(w, s) for s in window) for w in wanted)
        if total / weight > best[0]:
            best = (total / weight, number + 1)
    return best


def verify(repo: GitRepo, report: ParsedReport, ref: str | None = None) -> VerificationResult:
    sha, label, reason = choose_ref(repo, report, ref)
    fallback = repo.resolve(repo.default_ref())
    verifier = Verifier(repo, sha, fallback)
    result = VerificationResult(
        ref=sha,
        ref_label=label,
        ref_reason=reason,
        fallback_ref=fallback,
        claims=_own_files([verifier.check(c) for c in report.claims]),
    )
    from .codecheck import check_code

    result.facts = check_code(verifier, report, result, described_text(report.text))
    return result


def _own_files(claims: list[Claim]) -> list[Claim]:
    """A real crash passes through the reporter's test program too. Its files are not a claim about
    the project, as long as the trace also goes through the project."""
    traced = [c for c in claims if c.from_trace]
    if not any(c.status is ClaimStatus.VERIFIED for c in traced):
        return claims
    return [
        c.model_copy(
            update={
                "status": ClaimStatus.UNVERIFIABLE,
                "evidence": "not in the project; probably the reporter's test program",
            }
        )
        if c.from_trace and c.status is ClaimStatus.NOT_FOUND
        else c
        for c in claims
    ]
