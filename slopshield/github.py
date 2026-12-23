"""A small GitHub REST client. Endpoint docs are linked from docs/DECISIONS.md."""

from __future__ import annotations

import re
import time
from typing import Any

import httpx

from .dedup import KnownIssue
from .pr import IssueInfo

API = "https://api.github.com"
API_VERSION = "2022-11-28"
MARKER = "<!-- slopshield-card -->"
MAX_COMMENT = 60_000
_REPO = re.compile(r"^[\w.-]+/[\w.-]+$")


class GitHub:
    """Calls for one repository with one token (installation token, GITHUB_TOKEN or none)."""

    def __init__(self, repo: str, token: str | None, client: httpx.Client | None = None) -> None:
        if not _REPO.match(repo):
            raise ValueError(f"not a repository name: {repo!r}")
        self.repo = repo
        self.token = token
        self.client = client or httpx.Client(timeout=30)

    def request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": API_VERSION}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        url = path if path.startswith(API) else f"{API}{path}"
        return self.client.request(method, url, headers=headers, **kwargs)

    def get(self, path: str, **params: Any) -> Any:
        response = self.request("GET", path, params=params)
        response.raise_for_status()
        return response.json()

    def pages(self, path: str, limit: int, **params: Any) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        response = self.request("GET", path, params={"per_page": 100, **params})
        while True:
            response.raise_for_status()
            items += response.json()
            following = response.links.get("next", {}).get("url", "")
            # Only follow links back to the API, because the request carries the token.
            if len(items) >= limit or not following.startswith(f"{API}/"):
                return items[:limit]
            response = self.request("GET", following)

    # -- reading -----------------------------------------------------------------------------

    def repository(self) -> dict[str, Any]:
        return dict(self.get(f"/repos/{self.repo}"))

    def advisory(self, ghsa_id: str) -> dict[str, Any]:
        return dict(self.get(f"/repos/{self.repo}/security-advisories/{_ghsa(ghsa_id)}"))

    def issue(self, number: int) -> dict[str, Any]:
        return dict(self.get(f"/repos/{self.repo}/issues/{number}"))

    def pull(self, number: int) -> dict[str, Any]:
        return dict(self.get(f"/repos/{self.repo}/pulls/{number}"))

    def issue_info(self, number: int) -> IssueInfo:
        response = self.request("GET", f"/repos/{self.repo}/issues/{number}")
        if response.status_code in (404, 410):
            return IssueInfo(number=number, exists=False)
        response.raise_for_status()
        data = response.json()
        return IssueInfo(
            number=number, title=data.get("title") or "", state=data.get("state") or ""
        )

    def known_advisories(self, limit: int = 500) -> list[KnownIssue]:
        rows = self.pages(f"/repos/{self.repo}/security-advisories", limit)
        return [
            KnownIssue(
                source="github_advisory",
                id=row["ghsa_id"],
                title=row.get("summary") or row["ghsa_id"],
                text=row.get("description") or "",
                url=row.get("html_url"),
                cwe=(row.get("cwe_ids") or [None])[0],
            )
            for row in rows
        ]

    def known_issues(self, limit: int = 300) -> list[KnownIssue]:
        rows = self.pages(f"/repos/{self.repo}/issues", limit, state="all")
        return [
            KnownIssue(
                source="github_issue",
                id=f"#{row['number']}",
                title=row.get("title") or "",
                text=(row.get("body") or "")[:8000],
                url=row.get("html_url"),
            )
            for row in rows
            if "pull_request" not in row
        ]

    def permission(self, username: str) -> str:
        """admin, write, read or none; the docs map the maintain role to write."""
        if not re.fullmatch(r"[A-Za-z0-9-]{1,39}", username):
            return "none"
        path = f"/repos/{self.repo}/collaborators/{username}/permission"
        response = self.request("GET", path)
        if response.status_code == 404:
            return "none"
        response.raise_for_status()
        return str(response.json().get("permission", "none"))

    # -- writing -----------------------------------------------------------------------------

    def upsert_comment(self, path: str, card: str) -> None:
        """Create our comment, or edit the one we made before."""
        body = f"{MARKER}\n{card}"
        if len(body) > MAX_COMMENT:
            body = body[:MAX_COMMENT] + "\n\n[The card was cut here because it is too long.]"
        for comment in self.pages(path, 300):
            author = comment.get("user") or {}
            if author.get("type") == "Bot" and (comment.get("body") or "").startswith(MARKER):
                self.request("PATCH", comment["url"], json={"body": body}).raise_for_status()
                return
        self.request("POST", path, json={"body": body}).raise_for_status()

    def post_advisory_comment(self, ghsa_id: str, card: str) -> None:
        """Public preview API. The reporter can read this comment too."""
        path = f"/repos/{self.repo}/security-advisories/{_ghsa(ghsa_id)}/comments"
        self.upsert_comment(path, card)

    def post_issue_comment(self, number: int, card: str) -> None:
        self.upsert_comment(f"/repos/{self.repo}/issues/{number}/comments", card)


def _ghsa(value: str) -> str:
    if not re.fullmatch(r"GHSA(-[a-z0-9]{4}){3}", value):
        raise ValueError(f"not an advisory id: {value!r}")
    return value


class App:
    """Authentication as a GitHub App: a short-lived JWT, exchanged for installation tokens."""

    def __init__(self, app_id: str, private_key: str, client: httpx.Client | None = None) -> None:
        self.app_id = app_id
        self.private_key = private_key
        self.client = client or httpx.Client(timeout=30)
        self._tokens: dict[str, tuple[float, str]] = {}

    def jwt(self) -> str:
        import jwt

        now = int(time.time())
        payload = {"iat": now - 60, "exp": now + 540, "iss": self.app_id}
        return jwt.encode(payload, self.private_key, algorithm="RS256")

    def token(self, repo: str) -> str:
        """An installation token limited to one repository."""
        cached = self._tokens.get(repo)
        if cached and cached[0] > time.time():
            return cached[1]
        api = GitHub(repo, self.jwt(), self.client)
        installation = int(api.get(f"/repos/{repo}/installation")["id"])
        response = api.request(
            "POST",
            f"/app/installations/{installation}/access_tokens",
            json={"repositories": [repo.split("/")[1]]},
        )
        response.raise_for_status()
        token = str(response.json()["token"])
        self._tokens[repo] = (time.time() + 45 * 60, token)  # they last an hour
        return token

    def for_repo(self, repo: str) -> GitHub:
        return GitHub(repo, self.token(repo), self.client)
