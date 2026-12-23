"""Client for the public OSV.dev API. Docs: https://google.github.io/osv.dev/post-v1-query/

Only the package name is sent. Report content never is.
"""

from __future__ import annotations

from typing import Any

import httpx

from .dedup import KnownIssue

OSV_QUERY = "https://api.osv.dev/v1/query"
MAX_PAGES = 5


def query_package(
    ecosystem: str, name: str, client: httpx.Client | None = None
) -> list[KnownIssue]:
    own = client is None
    client = client or httpx.Client(timeout=30)
    issues: list[KnownIssue] = []
    body: dict[str, Any] = {"package": {"ecosystem": ecosystem, "name": name}}
    try:
        for _ in range(MAX_PAGES):
            response = client.post(OSV_QUERY, json=body)
            response.raise_for_status()
            data = response.json()
            issues += [to_issue(v) for v in data.get("vulns", []) if not v.get("withdrawn")]
            token = data.get("next_page_token")
            if not token:
                break
            body["page_token"] = token
    finally:
        if own:
            client.close()
    return issues


def to_issue(vuln: dict[str, Any]) -> KnownIssue:
    details = str(vuln.get("details") or "")
    specific = vuln.get("database_specific")
    cwes = specific.get("cwe_ids") if isinstance(specific, dict) else None
    return KnownIssue(
        source="osv",
        id=str(vuln["id"]),
        title=str(vuln.get("summary") or details.split("\n")[0][:120] or vuln["id"]),
        text=details,
        url=f"https://osv.dev/vulnerability/{vuln['id']}",
        cwe=str(cwes[0]) if cwes else None,
    )
