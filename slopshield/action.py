"""The GitHub Action. Output goes to the job summary and to a file for the artifact.

On a public repository anyone can read job summaries, logs and artifacts. So the Action refuses to
handle private advisories there, and prints a card only with ``allow-public-output: true``.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from .github import GitHub
from .gitrepo import GitRepo
from .jobs import run_job


class ActionError(ValueError):
    """The workflow is set up in a way the Action can't or won't run."""


def choose_job(
    event_name: str, event: dict[str, Any], ghsa_id: str, label: str
) -> tuple[str, str] | None:
    """(kind, target), or None if the event needs no triage."""
    if ghsa_id:
        return "advisory", ghsa_id
    if event_name in ("pull_request", "pull_request_target"):
        return "pull_request", str(event["pull_request"]["number"])
    if event_name == "issues":
        labels = {item["name"].lower() for item in event["issue"].get("labels") or []}
        return ("issue", str(event["issue"]["number"])) if label.lower() in labels else None
    raise ActionError(f"the event {event_name!r} is not supported; set the ghsa-id input")


def check_visibility(kind: str, private: bool, allow_public: bool) -> None:
    if private:
        return
    if kind == "advisory":
        raise ActionError(
            "this repository is public, so the job summary, logs and artifacts are public too. "
            "Private advisories are not triaged here. Use the CLI, the GitHub App or a private "
            "repository."
        )
    if not allow_public:
        raise ActionError(
            "this repository is public, so everyone could read the card. Set "
            "allow-public-output: true if that is what you want."
        )


def run() -> int:
    env = os.environ
    event = json.loads(Path(env["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    job = choose_job(
        env["GITHUB_EVENT_NAME"],
        event,
        env.get("SLOPSHIELD_GHSA_ID", "").strip(),
        env.get("SLOPSHIELD_SECURITY_LABEL") or "security",
    )
    if job is None:
        print("The issue doesn't have the security label. Nothing to do.")
        return 0
    kind, target = job
    api = GitHub(env["GITHUB_REPOSITORY"], env.get("GITHUB_TOKEN"))
    info = event.get("repository") or {}
    if "default_branch" not in info or "private" not in info:
        info = api.repository()
    allow_public = env.get("SLOPSHIELD_ALLOW_PUBLIC_OUTPUT", "").lower() == "true"
    check_visibility(kind, bool(info["private"]), allow_public)

    repo = GitRepo.open(env["GITHUB_WORKSPACE"], token=env.get("GITHUB_TOKEN"))
    # HEAD is the contributor's commit in a pull request, so the settings must come from the branch.
    repo.default_branch = f"origin/{info['default_branch']}"
    repo.name = env["GITHUB_REPOSITORY"].split("/")[1]
    outcome = run_job(kind, target, api, repo, None)

    output = Path(env.get("SLOPSHIELD_OUTPUT") or "slopshield-card.md")
    output.write_text(outcome.card, encoding="utf-8")
    output.with_suffix(".json").write_text(
        outcome.result.model_dump_json(indent=2), encoding="utf-8"
    )
    if summary := env.get("GITHUB_STEP_SUMMARY"):
        with Path(summary).open("a", encoding="utf-8") as handle:
            handle.write(outcome.card)
    if github_output := env.get("GITHUB_OUTPUT"):
        verdict = outcome.result.verdict
        with Path(github_output).open("a", encoding="utf-8") as handle:
            handle.write(f"state={verdict.state.value if verdict else ''}\n")
            handle.write(f"priority={verdict.priority if verdict else 0}\n")
    print(f"Card written to {output}", file=sys.stderr)
    return 0
