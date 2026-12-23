"""Webhook signatures and turning events into jobs.

A job holds only ids (repository, kind, number). The content is read again from the API when the job
runs, so embargoed text is never written to the job table.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from typing import Any

PR_ACTIONS = {"opened", "reopened", "synchronize", "ready_for_review", "edited"}
COMMAND = re.compile(r"^\s*/slopshield\s+triage\s*$", re.M)


def valid_signature(secret: str, body: bytes, header: str | None) -> bool:
    if not header or not header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected.encode(), header.encode())


def to_job(event: str, payload: dict[str, Any], label: str) -> dict[str, Any] | None:
    """A job, or None for events that need no work."""
    action = payload.get("action")
    repository = payload.get("repository") or {}
    repo = repository.get("full_name")
    if not repo:
        return None
    job: dict[str, Any] = {"repo": repo}
    if event == "repository_advisory" and action == "reported":
        return {**job, "kind": "advisory", "target": payload["repository_advisory"]["ghsa_id"]}
    if event == "issues" and action in ("opened", "labeled", "edited"):
        issue = payload["issue"]
        labels = {item["name"].lower() for item in issue.get("labels") or []}
        added = ((payload.get("label") or {}).get("name") or "").lower()
        if label.lower() in labels and (action != "labeled" or added == label.lower()):
            return {**job, "kind": "issue", "target": str(issue["number"])}
        return None
    if event == "pull_request" and action in PR_ACTIONS:
        pull = payload["pull_request"]
        if pull.get("draft"):
            return None
        if action == "edited" and not {"title", "body"} & set(payload.get("changes") or {}):
            return None
        return {**job, "kind": "pull_request", "target": str(pull["number"])}
    if event == "issue_comment" and action == "created":
        comment = payload["comment"]
        if not COMMAND.search(comment.get("body") or ""):
            return None
        issue = payload["issue"]
        kind = "pull_request" if "pull_request" in issue else "issue"
        # The worker checks this person's permission before it does anything.
        return {
            **job,
            "kind": kind,
            "target": str(issue["number"]),
            "requested_by": comment["user"]["login"],
        }
    return None
