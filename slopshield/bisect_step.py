"""One step of ``git bisect run``: exit 0 for good, 1 for bad, 125 to skip, 128+ to stop."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

from . import sandbox
from .bisect import StepFile, verdict_for
from .gitrepo import GitRepo
from .reproduce import run_job

EXIT = {"good": 0, "bad": 1, "skip": 125}
STOP = 128


def main(argv: list[str]) -> int:
    step = StepFile.model_validate_json(Path(argv[0]).read_text(encoding="utf-8"))
    repo = GitRepo(Path(step.git_dir), step.repo_name)
    sha = repo.resolve("BISECT_HEAD")
    if sha is None:
        return STOP
    if time.time() > step.deadline:
        verdict, note, reason = "timeout", "", "out of time"
    else:
        engine = sandbox.find_engine(step.job.sandbox.allow_rootful)
        result = run_job(repo, sha, step.job, engine)
        verdict = verdict_for(result, step.kind)
        note = result.finding.kind if result.finding else ""
        reason = result.reason
    with Path(step.log).open("a", encoding="utf-8") as log:
        entry = {"sha": sha, "verdict": verdict, "note": note, "reason": reason}
        log.write(json.dumps(entry) + "\n")
    return EXIT.get(verdict, STOP)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
