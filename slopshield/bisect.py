"""Stage 5: find the commit that introduced a reproduced bug, with ``git bisect run``.

Bisect works in a throwaway bare clone with ``--no-checkout``. Each step packs the tree with
``git archive`` and builds it in the sandbox, so no revision is ever checked out on the host.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from pydantic import BaseModel

from . import sandbox
from .gitrepo import GitRepo, git_env, version_tuple
from .models import BisectResult, ReproOutcome, ReproResult
from .reproduce import ReproJob, run_job


class StepFile(BaseModel):
    git_dir: str
    repo_name: str
    job: ReproJob
    kind: str
    log: str
    deadline: float


def same_bug(result: ReproResult, kind: str) -> bool:
    return (
        result.outcome is ReproOutcome.REPRODUCED
        and result.finding is not None
        and result.finding.kind == kind
    )


def verdict_for(result: ReproResult, kind: str) -> str:
    """good, bad or skip, as git bisect understands them."""
    if same_bug(result, kind):
        return "bad"
    if result.outcome is ReproOutcome.BUILD_FAILED:
        return "skip"
    return "good"


def _test(
    repo: GitRepo, sha: str, job: ReproJob, kind: str, engine: sandbox.Engine
) -> dict[str, str]:
    result = run_job(repo, sha, job, engine)
    note = result.finding.kind if result.finding else ""
    return {"sha": sha, "verdict": verdict_for(result, kind), "note": note, "reason": result.reason}


def bisect(
    repo: GitRepo,
    bad: str,
    job: ReproJob,
    finding_kind: str,
    engine: sandbox.Engine,
    *,
    max_seconds: int = 3600,
) -> BisectResult:
    started = time.monotonic()
    out = BisectResult(ran=True)
    history: list[dict[str, str]] = []

    def spent() -> float:
        return time.monotonic() - started

    def finish(reason: str = "") -> BisectResult:
        out.reason = reason
        out.steps = len(history)
        out.seconds = round(spent(), 1)
        return out

    merged = set(repo.git("tag", "--merged", bad).splitlines())
    candidates = [t for t in repo.release_tags if t in merged and repo.resolve(t) != bad]
    candidates.reverse()  # newest first
    roots = repo.git("rev-list", "--max-parents=0", bad).split()
    good: str | None = None
    newest_bad = bad
    position, stride = 0, 1
    while position < len(candidates):
        if spent() > max_seconds:
            return finish("ran out of time while looking for a version without the bug")
        sha = repo.resolve(candidates[position])
        if sha is None:
            position += 1
            continue
        entry = _test(repo, sha, job, finding_kind, engine)
        history.append(entry)
        if entry["verdict"] == "good":
            good = sha
            break
        if entry["verdict"] == "bad":
            newest_bad = sha
            position += stride
            stride *= 2
            if position >= len(candidates) and position - stride // 2 < len(candidates) - 1:
                position = len(candidates) - 1
        else:
            position += 1
    if good is None:
        root = roots[-1] if roots else bad
        if repo.resolve(root) == newest_bad:
            _describe(repo, root, out)
            out.confidence = "medium"
            out.notes.append("The bug is already in the first commit of the repository.")
            _affected(repo, out)
            return finish()
        if root != bad and repo.resolve(root) != newest_bad:
            entry = _test(repo, root, job, finding_kind, engine)
            history.append(entry)
            if entry["verdict"] == "good":
                good = root
            elif entry["verdict"] == "bad":
                _describe(repo, root, out)
                out.confidence = "medium"
                out.notes.append("The bug is already in the first commit of the repository.")
                return finish()
        if good is None:
            oldest = next((h["sha"] for h in reversed(history) if h["verdict"] == "bad"), None)
            where = f"; it is present in {oldest[:12]}" if oldest else ""
            return finish(f"no version without the bug could be built{where}")

    with tempfile.TemporaryDirectory(prefix="slopshield-bisect-") as tmp:
        copy = repo.bare_copy(Path(tmp) / "repo.git")
        log = Path(tmp) / "steps.jsonl"
        log.touch()
        step = StepFile(
            git_dir=str(copy.git_dir),
            repo_name=repo.name,
            job=job,
            kind=finding_kind,
            log=str(log),
            deadline=time.time() + max_seconds - spent(),
        )
        step_file = Path(tmp) / "step.json"
        step_file.write_text(step.model_dump_json(), encoding="utf-8")
        copy.git("bisect", "start", "--no-checkout", newest_bad, good)
        # -I keeps Python from importing anything out of the repository's directory.
        command = [sys.executable, "-I", "-m", "slopshield.bisect_step", str(step_file)]
        done = subprocess.run(
            ["git", f"--git-dir={copy.git_dir}", "bisect", "run", *command],
            capture_output=True,
            text=True,
            env=git_env(),
            cwd=copy.git_dir,
            check=False,
        )
        steps = [json.loads(ln) for ln in log.read_text(encoding="utf-8").splitlines()]
        history += steps
        text = done.stdout + done.stderr
        found = copy.resolve("refs/bisect/bad")
        if "first bad commit" not in text and "is the first" not in text:
            if "only 'skip'ped commits left" in text or "skipped commits left" in text.lower():
                if found:
                    _describe(repo, found, out)
                out.confidence = "low"
                out.notes.append(
                    "Some revisions next to this one do not build, so an earlier commit may be the "
                    "real one."
                )
                _affected(repo, out)
                return finish()
            if any(s["verdict"] == "timeout" for s in steps):
                return finish("ran out of time during the bisect")
            return finish(f"git bisect stopped: {text.strip()[-200:]}")
        if found is None:
            return finish("git bisect finished without naming a commit")
        _describe(repo, found, out)

    skipped = sum(h["verdict"] == "skip" for h in history)
    broken = sum(h["note"] == "poc-compile-error" for h in history)
    out.confidence = "medium" if skipped or broken else "high"
    if skipped:
        out.notes.append(f"{skipped} revisions did not build and were skipped.")
    if broken:
        out.notes.append(
            f"The PoC does not compile against {broken} older revisions. They were counted as not "
            "affected."
        )
    _affected(repo, out)
    return finish()


def _describe(repo: GitRepo, sha: str, out: BisectResult) -> None:
    out.commit, out.author_date, out.subject = repo.commit_info(sha)


def _affected(repo: GitRepo, out: BisectResult) -> None:
    if out.commit is None:
        return
    containing = set(repo.git("tag", "--contains", out.commit).splitlines())
    tags = [t for t in repo.release_tags if t in containing]
    out.affected_tags = tags
    if tags:
        out.first_affected_tag = min(tags, key=lambda t: version_tuple(t) or ())
        out.last_affected_tag = tags[-1]
        out.notes.append(
            "The range lists release tags that contain the commit. A release that also contains the "
            "fix is not affected."
        )
