"""The SlopShield benchmark.

Run it with the project installed and a working sandbox:

    pip install -e ".[embeddings,dev]"
    slopshield sandbox build --allow-rootful
    python -m bench.run              # writes bench/RESULTS.md and prints a summary
    python -m bench.run --quick      # skip the parts that clone curl or build containers

What it measures, and how honestly:

* Claim verification (precision/recall) uses a labelled set whose ground truth is construction, not
  opinion: TRUE claims are read straight out of the real curl tree, and FALSE claims are those same
  facts mutated (a renamed function, a shifted line, an invented file). No hand labels.
* Hallucinated-function detection is observed on the real AI-slop reports curl listed publicly: for
  every function or file named in those report titles, the label is whatever the real curl tree says
  right now. We store links and those names only, never the report bodies.
* Rejected reports: public reports that curl's maintainers closed as invalid, restated in our own
  words. Some were used while writing the checks and some were held out; the first result on the
  held-out ones is recorded in the data file and never updated.
* False alarms: curl's own advisories go through the same checks. Their claims are true, so every
  doubt is a mistake of ours. The misreadings found this way were fixed, so this set now guards
  against regressions; it is not an independent test.
* Affected-version range is checked against each real advisory's stated range, starting from the
  public "Introduced-in" commit.
* Reproduction and bisect run only against the project's own deliberately-vulnerable fixtures. The
  benchmark never builds or runs an exploit against real-world software; that is a deliberate safety
  boundary, written down in docs/DECISIONS.md, not a gap in the data.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from slopshield import __version__, sandbox
from slopshield.config import Config
from slopshield.gitrepo import GitRepo, version_tuple
from slopshield.intake import parse_report
from slopshield.models import Claim, ClaimKind, ClaimStatus, ReproOutcome
from slopshield.symbols import FUNCTION_KINDS, definitions, language_of
from slopshield.verify import Verifier, choose_ref, verify

HERE = Path(__file__).resolve().parent
DATA = HERE / "data"
CURL = "https://github.com/curl/curl"
ADVISORIES = "https://github.com/curl/curl-www"


@dataclass
class Metric:
    name: str
    headline: str
    detail: dict[str, Any] = field(default_factory=dict)
    rows: list[dict[str, Any]] = field(default_factory=list)


def open_curl(cache: Path) -> GitRepo:
    target = cache / "curl.git"
    if not target.exists():
        print("  cloning curl (once; this is large)…")
        subprocess.run(
            ["git", "clone", "--quiet", "--bare", "--filter=blob:none", CURL, str(target)],
            check=True,
        )
    return GitRepo(target, "curl", None)


# -- 1. claim verification with constructed ground truth -----------------------------------------


def _sample_real_symbols(repo: GitRepo, ref: str, want: int) -> list[tuple[str, str, int]]:
    """(function, file, line) for real functions defined in curl at ``ref``."""
    out: list[tuple[str, str, int]] = []
    for path in repo.files(ref):
        if not (path.startswith("lib/") and language_of(path) == "c"):
            continue
        source = repo.show(ref, path)
        if source is None:
            continue
        for found in definitions("c", source):
            if found.kind in FUNCTION_KINDS and len(found.name) > 4 and "_" in found.name:
                out.append((found.name, path, found.start))
        if len(out) >= want * 4:
            break
    out.sort()
    return out[:: max(1, len(out) // want)][:want]


def claim_verification(repo: GitRepo, ref: str, sha: str) -> Metric:
    verifier = Verifier(repo, sha)
    symbols = _sample_real_symbols(repo, sha, 60)
    cases: list[tuple[Claim, bool]] = []  # (claim, should_verify)
    others = sorted({s[1] for s in symbols})
    for name, path, line in symbols:
        # A file that never mentions the function, and the same one on every run.
        elsewhere = next(p for p in others if p != path and name not in (repo.text(sha, p) or ""))
        cases.append((Claim(kind=ClaimKind.SYMBOL, text="", value=name, file=path), True))
        cases.append((Claim(kind=ClaimKind.FILE, text="", value=path), True))
        cases.append((Claim(kind=ClaimKind.LINE, text="", value="", file=path, line=line), True))
        # Mutations whose ground truth is "not true of this code".
        cases.append((Claim(kind=ClaimKind.SYMBOL, text="", value=name + "_ex", file=path), False))
        cases.append((Claim(kind=ClaimKind.FILE, text="", value=f"src/{name}.c"), False))
        cases.append(
            (Claim(kind=ClaimKind.LINE, text="", value="", file=path, line=line + 100000), False)
        )
        # The slop pattern that reads worst: a real function pinned to a real file it is not in.
        cases.append((Claim(kind=ClaimKind.SYMBOL, text="", value=name, file=elsewhere), False))
    truthy = {ClaimStatus.VERIFIED}
    tp = fp = fn = tn = 0
    misses: list[dict[str, Any]] = []
    for claim, should in cases:
        checked = verifier.check(claim)
        verified = checked.status in truthy
        if should and verified:
            tp += 1
        elif should and not verified:
            fn += 1
            misses.append(
                {"value": claim.value, "kind": claim.kind.value, "got": checked.status.value}
            )
        elif not should and verified:
            fp += 1
            misses.append(
                {"value": claim.value, "kind": claim.kind.value, "got": "verified (wrong)"}
            )
        else:
            tn += 1
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return Metric(
        "claim_verification",
        f"precision {precision:.3f}, recall {recall:.3f}, F1 {f1:.3f} over {len(cases)} claims",
        {
            "claims": len(cases),
            "true_positive": tp,
            "false_positive": fp,
            "false_negative": fn,
            "true_negative": tn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "ref": ref,
        },
        misses[:20],
    )


# -- 2. hallucinated names in real slop reports --------------------------------------------------


def slop_tokens(repo: GitRepo, ref: str, sha: str) -> Metric:
    data = json.loads((DATA / "slop_reports.json").read_text())
    verifier = Verifier(repo, sha)
    present = absent = 0
    rows: list[dict[str, Any]] = []
    for report in data["reports"]:
        for token in report["tokens"]:
            if "/" in token or token.endswith(".c"):
                claim = Claim(kind=ClaimKind.FILE, text="", value=token)
            else:
                claim = Claim(kind=ClaimKind.SYMBOL, text="", value=token)
            status = verifier.check(claim).status
            found = status is ClaimStatus.VERIFIED
            present += found
            absent += not found
            rows.append({"report": report["id"], "token": token, "found_in_curl": found})
    total = present + absent
    return Metric(
        "slop_report_tokens",
        f"{absent} of {total} function/file names in the AI-slop report titles are not in current "
        f"curl ({present} are real code, usually cited with a wrong conclusion)",
        {
            "named": total,
            "present": present,
            "absent": absent,
            "reports": len(data["reports"]),
            "ref": ref,
        },
        rows,
    )


# -- 2b. real reports with a known outcome -------------------------------------------------------


def _static_config() -> Config:
    config = Config()
    config.stages.reproduce = False
    config.dedup.embeddings = "hashing"
    return config


def rejected_reports(repo: GitRepo) -> Metric:
    """Reports that curl's maintainers rejected. Names and claims only; nothing is run."""
    from slopshield.pipeline import triage

    data = json.loads((DATA / "public_reports.json").read_text())
    rows: list[dict[str, Any]] = []
    for item in data["reports"]:
        report = parse_report(item["restated"], project="curl")
        result = triage(repo, report, _static_config(), save=False)
        assert result.verdict and result.verification
        rows.append(
            {
                "id": item["id"],
                "split": item["split"],
                "state": result.verdict.state.value,
                "priority": result.verdict.priority,
                "facts": [f"{f.kind.value} at {f.location}" for f in result.verification.facts],
            }
        )
    ready = sum(r["state"] == "ready_for_human" for r in rows)
    with_fact = sum(bool(r["facts"]) for r in rows)
    first = data["first_run_on_held_out"]
    return Metric(
        "rejected_reports",
        f"{len(rows) - ready} of {len(rows)} kept out of 'ready for human'; a specific fact against "
        f"the report found in {with_fact} of {len(rows)}. On the {first['reports']} held-out reports "
        f"the first run found one in {first['with_fact']} and let {first['ready_for_human']} through",
        {
            "reports": len(rows),
            "ready_for_human": ready,
            "with_fact": with_fact,
            "highest_priority": max(r["priority"] for r in rows),
            "first_run_on_held_out": first,
        },
        rows,
    )


def open_advisories(cache: Path) -> Path:
    target = cache / "curl-www"
    if not target.exists():
        print("  cloning curl's website (once), for its advisories…")
        subprocess.run(
            ["git", "clone", "--quiet", "--depth", "1", ADVISORIES, str(target)], check=True
        )
    return target / "docs"


def genuine_advisories(repo: GitRepo, docs: Path) -> Metric:
    """False alarms: curl's own published advisories, whose claims are true by definition."""
    rows: list[dict[str, Any]] = []
    total = 0
    for path in sorted(docs.glob("CVE-*.md")):
        text = path.read_text(encoding="utf-8", errors="replace")
        body = re.search(r"VULNERABILITY\n-+\n(.*?)\nINFO\n", text, re.S)
        versions = re.search(r"Affected versions: curl [\d.]+ to and including ([\d.]+)", text)
        if not body or not versions:
            continue
        total += 1
        title = text.splitlines()[0]
        report = parse_report(
            f"# {title}\n\n{body.group(1)}\n\nAffected version: {versions.group(1)}\n",
            project="curl",
        )
        result = verify(repo, report)
        wrong = [
            f"{c.text}: {c.evidence}"
            for c in result.claims
            if c.status in (ClaimStatus.NOT_FOUND, ClaimStatus.MISMATCH)
        ] + [f.text for f in result.facts]
        if wrong:
            rows.append({"id": path.stem, "doubted": wrong})
    return Metric(
        "genuine_advisories",
        f"{len(rows)} of {total} genuine curl advisories wrongly doubted",
        {"advisories": total, "wrongly_doubted": len(rows)},
        rows,
    )


# -- 3. affected version range -------------------------------------------------------------------


def affected_range(repo: GitRepo) -> Metric:
    cves = json.loads((DATA / "curl_cves.json").read_text())
    releases = repo.release_tags
    checked = correct = skipped = 0
    rows: list[dict[str, Any]] = []
    for cve in cves:
        sha = repo.resolve(cve["introduced"])
        if sha is None:
            skipped += 1
            continue
        containing = set(repo.git("tag", "--contains", sha).splitlines())
        tags = [t for t in releases if t in containing]
        if not tags:
            skipped += 1
            continue
        first = min(tags, key=lambda t: version_tuple(t) or ())
        # Compare as version numbers: version_tuple drops trailing zeros on both sides, so the tag
        # curl-7_77_0 and the advisory's "7.77.0" both become (7, 77).
        got = version_tuple(first)
        hit = got == version_tuple(cve["first_affected"])
        checked += 1
        correct += hit
        if not hit:
            readable = ".".join(str(n) for n in (got or ()))
            rows.append(
                {"id": cve["id"], "expected": cve["first_affected"], "got": readable, "tag": first}
            )
    accuracy = correct / checked if checked else 0.0
    return Metric(
        "affected_range",
        f"first affected release correct for {correct} of {checked} real curl CVEs "
        f"({accuracy:.1%}); {skipped} skipped (commit not in a shallow clone window)",
        {
            "checked": checked,
            "correct": correct,
            "skipped": skipped,
            "accuracy": round(accuracy, 4),
        },
        rows[:20],
    )


# -- 4. related-advisory retrieval (duplicate detection) -----------------------------------------


def duplicate_detection(repo: GitRepo) -> Metric:
    from collections import defaultdict

    from slopshield.config import DedupConfig
    from slopshield.dedup import KnownIssue, find_duplicates
    from slopshield.embeddings import get_embedder

    cves = json.loads((DATA / "curl_cves.json").read_text())
    by_commit: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for cve in cves:
        by_commit[cve["introduced"]].append(cve)
    # Ground truth "related" = same introducing commit AND same CWE (same bug family, not just area).
    families = [group for group in by_commit.values() if len(group) >= 2]
    issues = [
        KnownIssue(
            source="curl",
            id=c["id"],
            title=c["title"],
            text=f"{c['title']} in the {c['area']} code ({c['cwe']})",
            cwe=c["cwe"],
        )
        for c in cves
    ]
    embedder = get_embedder(DedupConfig().embeddings, DedupConfig().model)
    hits = queries = 0
    rows: list[dict[str, Any]] = []
    for family in families:
        relatives = {c["id"] for c in family}
        for member in family:
            siblings = relatives - {member["id"]}
            if not siblings:
                continue
            query = parse_report(
                f"{member['title']} in the {member['area']} code ({member['cwe']})",
                title=member["title"],
            )
            corpus = [i for i in issues if i.id != member["id"]]
            result = find_duplicates(query, corpus, embedder, top=3, floor=0.0)
            top_ids = {c.id for c in result.candidates[:3]}
            queries += 1
            found = bool(top_ids & siblings)
            hits += found
            if not found:
                rows.append(
                    {
                        "id": member["id"],
                        "expected_one_of": sorted(siblings)[:3],
                        "got": sorted(top_ids),
                    }
                )
    at_k = hits / queries if queries else 0.0
    return Metric(
        "duplicate_detection",
        f"a true relative is in the top 3 for {hits} of {queries} queries "
        f"(precision@3 proxy {at_k:.1%}) over {len(families)} real curl advisory families",
        {
            "queries": queries,
            "hits": hits,
            "precision_at_3": round(at_k, 4),
            "families": len(families),
            "embedder": embedder.name,
        },
        rows[:15],
    )


# -- 5. reproduction and bisect on the fixtures --------------------------------------------------


def reproduction(cache: Path) -> Metric:
    from slopshield.pipeline import triage

    from .fixtures import build_cfgline, build_tinytmpl

    try:
        engine = sandbox.find_engine(allow_rootful=True)
    except sandbox.SandboxUnavailable as exc:
        return Metric("reproduction", f"skipped: no sandbox ({exc})")
    if not sandbox.image_exists(engine, sandbox.DEFAULT_IMAGE):
        return Metric("reproduction", "skipped: run 'slopshield sandbox build' first")

    config = Config()
    config.sandbox.allow_rootful = True
    config.dedup.embeddings = "hashing"
    config.sandbox.run_timeout = 20
    cases = [
        (
            "cfgline / heap overflow",
            build_cfgline,
            "heap_overflow.md",
            "cfgline",
            "heap-buffer-overflow",
        ),
        ("cfgline / crash in the PoC itself", build_cfgline, "self_inflicted.md", "cfgline", None),
        ("tinytmpl / recursion", build_tinytmpl, "recursion.md", "tinytmpl", "RecursionError"),
    ]
    reports = HERE.parent / "tests" / "fixtures" / "reports"
    reproduced = bisected = 0
    expect_repro = 0
    rows: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="bench-") as tmp:
        for label, build, report_name, project, kind in cases:
            path, introduced = build(Path(tmp) / project.replace("/", "_") / report_name[:4])
            repo = GitRepo.open(str(path))
            report = parse_report((reports / report_name).read_text(), project=project)
            result = triage(repo, report, config, save=False)
            assert result.repro is not None
            got = result.repro.outcome
            is_repro = got is ReproOutcome.REPRODUCED
            should_repro = kind is not None
            expect_repro += should_repro
            reproduced += is_repro == should_repro
            bisect_ok = True
            if should_repro:
                bisect_ok = bool(result.bisect and result.bisect.commit == introduced)
                bisected += bisect_ok
            rows.append(
                {
                    "case": label,
                    "outcome": got.value,
                    "as_expected": is_repro == should_repro,
                    "finding": result.repro.finding.kind if result.repro.finding else None,
                    "bisect_commit_correct": bisect_ok if should_repro else "n/a",
                }
            )
    return Metric(
        "reproduction",
        f"reproduction verdict correct in {reproduced} of {len(cases)} fixture cases; "
        f"bisect found the exact introducing commit in {bisected} of {expect_repro} reproduced cases",
        {
            "cases": len(cases),
            "verdict_correct": reproduced,
            "bisect_correct": bisected,
            "reproduced_cases": expect_repro,
        },
        rows,
    )


# -- driver --------------------------------------------------------------------------------------


def write_results(metrics: list[Metric], seconds: float) -> None:
    import datetime

    lines = [
        "# Benchmark results",
        "",
        "Regenerate with `python -m bench.run`. Every number here is measured by that command; "
        "nothing is written by hand. How each number is obtained, and the safety boundary on what "
        "the benchmark runs, is described in `bench/README.md` and `bench/run.py`.",
        "",
        f"- SlopShield version: {__version__}",
        f"- Generated: {datetime.datetime.now(datetime.UTC):%Y-%m-%d %H:%M UTC}",
        f"- Run time: {seconds:.0f} s",
        "",
        "## Summary",
        "",
        "| Metric | Result |",
        "|---|---|",
    ]
    titles = {
        "claim_verification": "Claim verification (constructed labels, real curl)",
        "slop_report_tokens": "Hallucinated names in real AI-slop reports",
        "rejected_reports": "Real reports that curl rejected (restated)",
        "genuine_advisories": "False alarms on genuine curl advisories",
        "affected_range": "Affected-range from the introducing commit (real curl CVEs)",
        "duplicate_detection": "Related-advisory retrieval (real curl families)",
        "reproduction": "Reproduction and bisect (fixtures only)",
    }
    for metric in metrics:
        lines.append(f"| {titles.get(metric.name, metric.name)} | {metric.headline} |")
    lines.append("")
    for metric in metrics:
        lines += [f"## {titles.get(metric.name, metric.name)}", "", metric.headline, ""]
        if metric.detail:
            lines.append("```json")
            lines.append(json.dumps(metric.detail, indent=2))
            lines.append("```")
            lines.append("")
        if metric.rows:
            lines += ["<details><summary>per-item detail</summary>", "", "```json"]
            lines.append(json.dumps(metric.rows, indent=2))
            lines += ["```", "", "</details>", ""]
    (HERE / "RESULTS.md").write_text("\n".join(lines), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the SlopShield benchmark.")
    parser.add_argument("--quick", action="store_true", help="skip curl clone and the sandbox")
    parser.add_argument("--cache", type=Path, default=HERE / ".cache")
    args = parser.parse_args(argv)
    args.cache.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    metrics: list[Metric] = []

    if not args.quick:
        print("curl static metrics…")
        curl = open_curl(args.cache)
        sha, label, _ = choose_ref(curl, parse_report("# x"), None)
        metrics.append(claim_verification(curl, label, sha))
        metrics.append(slop_tokens(curl, label, sha))
        metrics.append(rejected_reports(curl))
        metrics.append(genuine_advisories(curl, open_advisories(args.cache)))
        metrics.append(affected_range(curl))
        metrics.append(duplicate_detection(curl))
        print("reproduction on the fixtures…")
        metrics.append(reproduction(args.cache))
    else:
        print("quick mode: fixtures only")
        metrics.append(reproduction(args.cache))

    seconds = time.monotonic() - started
    write_results(metrics, seconds)
    print()
    for metric in metrics:
        print(f"• {metric.name}: {metric.headline}")
    print(f"\nWrote {HERE / 'RESULTS.md'} in {seconds:.0f} s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
