"""Reading a project's Vouch list, if it has one. Format: https://github.com/mitchellh/vouch"""

from __future__ import annotations

from .gitrepo import GitRepo

VOUCH_FILES = ("VOUCHED.td", ".github/VOUCHED.td")


def parse_vouched(text: str) -> dict[str, bool]:
    """Handle -> True (vouched) or False (denounced). Handles are lower-cased ``name`` for GitHub
    and ``platform:name`` for anything else."""
    entries: dict[str, bool] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        handle = line.split()[0].lower()
        listed = not handle.startswith("-")
        entries[handle.lstrip("-").removeprefix("github:")] = listed
    return entries


def vouch_status(repo: GitRepo, username: str | None) -> bool | None:
    """True or False if the project's list names this user, else None."""
    if not username:
        return None
    head = repo.default_ref()
    for name in VOUCH_FILES:
        text = repo.text(head, name)
        if text is not None:
            return parse_vouched(text).get(username.lower())
    return None
