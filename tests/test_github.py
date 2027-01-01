"""Webhooks, the worker, the dashboard, the Action and pull requests, against a fake GitHub."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from slopshield import action
from slopshield.config import Config
from slopshield.github import App, GitHub
from slopshield.gitrepo import GitRepo
from slopshield.intake import parse_report
from slopshield.jobs import advisory_job
from slopshield.models import ClaimStatus, QueueState
from slopshield.pipeline import triage
from slopshield.pr import IssueInfo, PullRequest, render_pr_card, triage_pr
from slopshield.server.app import create_app, render_markdown
from slopshield.server.settings import Settings
from slopshield.server.webhooks import to_job, valid_signature
from slopshield.server.worker import Worker
from slopshield.store import ReportRow, Store

from .conftest import FIXTURES, Project, commit, git, new_repo, report

SECRET = "webhook-secret-for-tests"
GHSA = "GHSA-aaaa-bbbb-cccc"


@pytest.fixture(scope="session")
def key() -> str:
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()


class FakeGitHub:
    """Answers the endpoints SlopShield uses and records every write."""

    def __init__(self) -> None:
        self.writes: list[tuple[str, str, Any]] = []
        self.roles = {"maintainer": "admin", "writer": "write", "stranger": "read"}
        self.comments: list[dict[str, Any]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("/installation"):
            return httpx.Response(200, json={"id": 7})
        if path.endswith("/access_tokens"):
            assert json.loads(request.content) == {"repositories": ["cfgline"]}
            return httpx.Response(201, json={"token": "installation-token"})
        if request.method in ("POST", "PATCH"):
            self.writes.append((request.method, path, json.loads(request.content)))
            return httpx.Response(201, json={})
        if path.endswith("/permission"):
            role = self.roles.get(path.split("/")[-2])
            if role is None:
                return httpx.Response(404)
            return httpx.Response(200, json={"permission": role})
        if path.endswith("/comments"):
            return httpx.Response(200, json=self.comments)
        if path.endswith(f"/security-advisories/{GHSA}"):
            return httpx.Response(200, json=self.advisory())
        if path.endswith("/security-advisories"):
            return httpx.Response(200, json=[self.advisory()])
        if path.endswith("/issues"):
            return httpx.Response(
                200, json=[{"number": 1, "title": "T", "body": "B", "pull_request": {}}]
            )
        return httpx.Response(404)

    @staticmethod
    def advisory() -> dict[str, Any]:
        text = report("heap_overflow.md")
        return {
            "ghsa_id": GHSA, "summary": "Heap overflow in cfg_parse_line", "description": text,
            "author": {"login": "reporter"}, "html_url": f"https://github.com/o/cfgline/{GHSA}",
        }  # fmt: skip


@pytest.fixture
def fake() -> FakeGitHub:
    return FakeGitHub()


@pytest.fixture
def github_app(fake: FakeGitHub, key: str) -> App:
    return App("1", key, httpx.Client(transport=httpx.MockTransport(fake)))


@pytest.fixture
def settings(key: str) -> Settings:
    return Settings(
        app_id="1", private_key=key, webhook_secret=SECRET, oauth_client_id="cid",
        oauth_client_secret="cs", session_secret="s" * 32, public_url="http://localhost",
        worker=False,
    )  # fmt: skip


@pytest.fixture
def store(tmp_path: Path) -> Store:
    return Store.at(tmp_path / "s.db")


def oauth(request: httpx.Request) -> httpx.Response:
    if request.url.path == "/login/oauth/access_token":
        login = dict(httpx.QueryParams(request.content.decode()))["code"]
        return httpx.Response(200, json={"access_token": f"token-{login}"})
    return httpx.Response(200, json={"login": request.headers["authorization"][13:]})


@pytest.fixture
def web(settings: Settings, store: Store, github_app: App) -> TestClient:
    client = httpx.AsyncClient(transport=httpx.MockTransport(oauth))
    return TestClient(create_app(settings, store, github_app, client), base_url="http://localhost")


def sign_in(web: TestClient, login: str) -> None:
    location = web.get("/login/github", follow_redirects=False).headers["location"]
    state = httpx.URL(location).params["state"]
    done = web.get("/callback", params={"code": login, "state": state}, follow_redirects=False)
    assert done.status_code == 303


def stored(store: Store, project: Project, config: Config) -> str:
    parsed = parse_report(report("heap_overflow.md"), project="cfgline", source_id="1")
    return triage(project.repo, parsed, config, repo_name="o/cfgline", store=store).id


# -- webhooks ------------------------------------------------------------------------------------


def send(
    web: TestClient, event: str, payload: dict[str, Any], delivery: str = "d"
) -> httpx.Response:
    body = json.dumps(payload).encode()
    digest = hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
    headers = {
        "X-Hub-Signature-256": f"sha256={digest}", "X-GitHub-Event": event,
        "X-GitHub-Delivery": delivery,
    }  # fmt: skip
    return web.post("/webhook", content=body, headers=headers)


def advisory_event() -> dict[str, Any]:
    return {
        "action": "reported",
        "repository": {"full_name": "o/cfgline"},
        "repository_advisory": {"ghsa_id": GHSA, "description": "EMBARGOED TEXT"},
    }


def test_signature() -> None:
    # The example from GitHub's documentation on validating webhook deliveries.
    good = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"
    assert valid_signature("It's a Secret to Everybody", b"Hello, World!", good)
    assert not valid_signature("It's a Secret to Everybody", b"Hello, World?", good)
    assert not valid_signature("x", b"", None)
    assert not valid_signature("x", b"", "sha256=é")


def test_unsigned_webhooks_are_refused(web: TestClient, store: Store) -> None:
    assert web.post("/webhook", content=b"{}").status_code == 401
    assert store.next_job() is None


def test_webhook_queues_ids_only_and_once(web: TestClient, store: Store) -> None:
    assert send(web, "repository_advisory", advisory_event()).json() == {"status": "queued"}
    assert send(web, "repository_advisory", advisory_event()).json() == {"status": "already queued"}
    job = store.next_job()
    assert job and job.payload == {"repo": "o/cfgline", "kind": "advisory", "target": GHSA}


def test_event_filter() -> None:
    base = {"repository": {"full_name": "o/r"}}
    issue = {"number": 3, "labels": [{"name": "Security"}]}
    assert to_job("issues", {**base, "action": "opened", "issue": issue}, "security")
    unlabeled = {**base, "action": "opened", "issue": {"number": 3, "labels": []}}
    assert to_job("issues", unlabeled, "security") is None
    draft = {**base, "action": "opened", "pull_request": {"number": 1, "draft": True}}
    assert to_job("pull_request", draft, "security") is None
    comment = {
        **base, "action": "created", "issue": {"number": 4, "pull_request": {}},
        "comment": {"body": "/slopshield triage", "user": {"login": "x"}},
    }  # fmt: skip
    job = to_job("issue_comment", comment, "security")
    assert job and job["kind"] == "pull_request" and job["requested_by"] == "x"
    assert to_job("push", base, "security") is None


# -- worker --------------------------------------------------------------------------------------


def make_worker(
    project: Project, store: Store, app: App, settings: Settings, yml: str = ""
) -> Worker:
    def open_repo(name: str, token: str) -> GitRepo:
        assert token == "installation-token"
        return GitRepo.open(str(project.path))

    return Worker(store, app, settings, open_repo)


def test_advisory_job_stays_private(
    c_project: Project, store: Store, github_app: App, settings: Settings, fake: FakeGitHub,
    monkeypatch: pytest.MonkeyPatch, config: Config,
) -> None:  # fmt: skip
    monkeypatch.setattr("slopshield.jobs.load_config", lambda repo: config)
    store.enqueue("1", {"repo": "o/cfgline", "kind": "advisory", "target": GHSA})
    assert make_worker(c_project, store, github_app, settings).run_once()
    [row] = store.reports()
    assert row.source_id == GHSA and row.repo == "o/cfgline"
    assert row.result["dedup"]["candidates"] == [], "it is not compared with itself"
    assert fake.writes == [], "nothing is posted by default"


def test_posting_is_opt_in_and_updates_one_comment(
    c_project: Project, github_app: App, fake: FakeGitHub, config: Config,
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    config.posting.advisory_comment = True
    monkeypatch.setattr("slopshield.jobs.load_config", lambda repo: config)
    api = github_app.for_repo("o/cfgline")
    advisory_job(api, c_project.repo, GHSA, None)
    [(method, path, body)] = fake.writes
    assert method == "POST" and path.endswith(f"/security-advisories/{GHSA}/comments")
    url = f"https://api.github.com/repos/o/cfgline/security-advisories/{GHSA}/comments/5"
    fake.comments = [{"body": body["body"], "user": {"type": "Bot"}, "url": url}]
    advisory_job(api, c_project.repo, GHSA, None)
    assert fake.writes[-1][0] == "PATCH"


def test_commands_from_strangers_are_ignored(
    c_project: Project, store: Store, github_app: App, settings: Settings
) -> None:
    job = {"repo": "o/cfgline", "kind": "issue", "target": "1", "requested_by": "stranger"}
    store.enqueue("1", job)
    assert make_worker(c_project, store, github_app, settings).run_once()
    assert store.reports() == []


def test_failed_job_is_recorded(
    c_project: Project, store: Store, github_app: App, settings: Settings
) -> None:
    store.enqueue("1", {"repo": "o/cfgline", "kind": "issue", "target": "99"})
    worker = make_worker(c_project, store, github_app, settings)
    assert worker.run_once() and not worker.run_once()


def test_pagination_stays_on_the_api() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "api.github.com"
        return httpx.Response(
            200, json=[{}], headers={"Link": '<https://evil.example/x>; rel="next"'}
        )

    api = GitHub("o/r", "t", httpx.Client(transport=httpx.MockTransport(handler)))
    assert api.pages("/x", 100) == [{}]


# -- dashboard -----------------------------------------------------------------------------------


def test_dashboard_needs_a_login(web: TestClient) -> None:
    for path in ("/", "/reports/x", "/reports/x/log"):
        answer = web.get(path, follow_redirects=False)
        assert answer.status_code == 303 and answer.headers["location"] == "/login"
    assert web.get("/healthz").status_code == 200


@pytest.mark.parametrize(
    ("login", "status"), [("maintainer", 200), ("writer", 404), ("stranger", 404), ("nobody", 404)]
)
def test_only_admins_see_reports(
    web: TestClient, store: Store, c_project: Project, config: Config, login: str, status: int
) -> None:
    report_id = stored(store, c_project, config)
    sign_in(web, login)
    assert web.get(f"/reports/{report_id}").status_code == status
    assert web.get(f"/reports/{report_id}/log").status_code == status
    assert ("Heap buffer overflow" in web.get("/").text) == (status == 200)


def test_login_state_is_checked(web: TestClient) -> None:
    web.get("/login/github", follow_redirects=False)
    assert web.get("/callback", params={"code": "maintainer", "state": "wrong"}).status_code == 400
    assert web.get("/callback", params={"code": "maintainer"}).status_code == 400


def test_resolution_needs_a_csrf_token(
    web: TestClient, store: Store, c_project: Project, config: Config
) -> None:
    report_id = stored(store, c_project, config)
    sign_in(web, "maintainer")
    url = f"/reports/{report_id}/resolution"
    assert web.post(url, data={"resolution": "accepted"}).status_code == 403
    token = web.get("/").text.split('name="csrf" value="')[1].split('"')[0]
    assert web.post(url, data={"resolution": "accepted", "csrf": token}).status_code == 200
    row = store.get(report_id)
    assert row and row.resolution == "accepted"


def csrf_of(web: TestClient) -> str:
    return web.get("/").text.split('name="csrf" value="')[1].split('"')[0]


def test_report_can_be_checked_again(
    web: TestClient, store: Store, c_project: Project, config: Config
) -> None:
    report_id = stored(store, c_project, config)
    with store.session() as session:
        row = session.get(ReportRow, report_id)
        assert row
        row.source, row.source_id = "github_issue", "#5"
    url = f"/reports/{report_id}/recheck"
    sign_in(web, "writer")
    assert web.post(url, data={"csrf": csrf_of(web)}).status_code == 404
    sign_in(web, "maintainer")
    assert web.post(url).status_code == 403
    token = csrf_of(web)
    for _ in range(2):  # pressing twice queues it once
        assert web.post(url, data={"csrf": token}).status_code == 200
    (job,) = store.open_jobs()
    assert job.payload == {"repo": "o/cfgline", "kind": "issue", "target": "5"}
    assert "Being checked again" in web.get(f"/reports/{report_id}").text
    assert "Checking issue 5" in web.get("/").text


def test_failed_checks_are_shown_to_admins_only(web: TestClient, store: Store) -> None:
    payload = {"repo": "o/cfgline", "kind": "issue", "target": "9", "requested_by": "writer"}
    for number in range(2):
        store.enqueue(f"d{number}", payload)
        job = store.next_job()
        assert job
        store.finish_job(job.id, "could not clone: <b>timeout</b>")
    sign_in(web, "writer")
    assert "Could not check" not in web.get("/").text
    assert web.post(f"/jobs/{job.id}/retry", data={"csrf": csrf_of(web)}).status_code == 404
    sign_in(web, "maintainer")
    page = web.get("/").text
    assert page.count("Could not check issue 9") == 1
    assert "&lt;b&gt;timeout" in page
    assert web.post(f"/jobs/{job.id}/retry").status_code == 403
    assert web.post(f"/jobs/{job.id}/retry", data={"csrf": csrf_of(web)}).status_code == 200
    (again,) = store.open_jobs()
    assert again.status == "queued"
    assert again.payload == payload  # the worker checks the requester again


def test_errors_are_pages_for_people_and_json_for_scripts(web: TestClient) -> None:
    html = {"Accept": "text/html"}
    sign_in(web, "maintainer")
    page = web.get("/reports/none", headers=html)
    assert page.status_code == 404
    assert "There is no such report" in page.text and "Go to the queue" in page.text
    assert web.get("/reports/none").json()["detail"].startswith("There is no such report")
    assert web.post("/webhook", content=b"{}").json() == {"detail": "Bad signature"}


def test_report_page_leads_with_the_verdict(
    web: TestClient, store: Store, c_project: Project, config: Config
) -> None:
    report_id = stored(store, c_project, config)
    sign_in(web, "maintainer")
    page = web.get(f"/reports/{report_id}").text
    assert (
        page.index("Next step:") < page.index("Claims found in the code") < page.index("<article")
    )
    assert "Thank you for the report." in page
    assert "Open <span>1</span>" in web.get("/").text


def test_empty_dashboard_explains_the_first_steps(web: TestClient) -> None:
    sign_in(web, "maintainer")
    page = web.get("/").text
    assert "No reports yet" in page and "/slopshield triage" in page


def test_security_headers(web: TestClient) -> None:
    headers = web.get("/login").headers
    assert "script-src 'self'" in headers["content-security-policy"]
    assert headers["cache-control"] == "no-store"


def test_hostile_report_cannot_inject_html(c_project: Project, config: Config) -> None:
    text = (
        "# <script>alert(1)</script> [x](javascript:alert(1))\n\n<img src=x onerror=alert(1)>\n\n"
        "```\n</details><script>alert(2)</script>\n<details>\n<summary>x</summary>\n```\n\n"
        "`foo<b>()` crashes in src/<i>x</i>.c and leaks memory for an attacker.\n"
    )
    from slopshield.card import render_card

    result = triage(c_project.repo, parse_report(text), config, save=False)
    html = render_markdown(render_card(result))
    for bad in ("<script", "<img", "<b>", "<i>", 'href="javascript'):
        assert bad not in html
    assert html.count("<details>") == html.count("</details>") > 0


# -- action --------------------------------------------------------------------------------------


def test_action_refuses_to_leak() -> None:
    with pytest.raises(action.ActionError, match="public"):
        action.check_visibility("advisory", private=False, allow_public=True)
    with pytest.raises(action.ActionError, match="allow-public-output"):
        action.check_visibility("issue", private=False, allow_public=False)
    action.check_visibility("advisory", private=True, allow_public=False)


def test_action_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    origin, head, base = pull_project(tmp_path)
    clone = tmp_path / "clone"
    git(tmp_path, "clone", "-q", str(origin), str(clone))
    git(clone, "checkout", "-q", head)
    event = {
        "repository": {"default_branch": "main", "private": True},
        "pull_request": {"number": 5},
    }
    (tmp_path / "event.json").write_text(json.dumps(event))

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/pulls/5"):
            return httpx.Response(200, json={
                "title": "Fix render_template", "body": "Changes `render_template()`. Fixes #9",
                "user": {"login": "x"}, "base": {"sha": base}, "head": {"sha": head},
            })  # fmt: skip
        return httpx.Response(404)

    monkeypatch.setattr(
        action, "GitHub",
        lambda repo, token: GitHub(repo, token, httpx.Client(transport=httpx.MockTransport(handler))),
    )  # fmt: skip
    for name, value in {
        "GITHUB_EVENT_PATH": tmp_path / "event.json", "GITHUB_EVENT_NAME": "pull_request",
        "GITHUB_REPOSITORY": "o/tinytmpl", "GITHUB_WORKSPACE": clone,
        "GITHUB_STEP_SUMMARY": tmp_path / "summary.md", "GITHUB_OUTPUT": tmp_path / "out",
        "SLOPSHIELD_OUTPUT": tmp_path / "card.md",
    }.items():  # fmt: skip
        monkeypatch.setenv(name, str(value))
    monkeypatch.delenv("SLOPSHIELD_GHSA_ID", raising=False)
    assert action.run() == 0
    card = (tmp_path / "summary.md").read_text()
    assert "Issue \\#9 exists" in card and "no such issue" in card
    assert "state=" in (tmp_path / "out").read_text()


# -- pull requests -------------------------------------------------------------------------------


def pull_project(tmp_path: Path) -> tuple[Path, str, str]:
    path = new_repo(FIXTURES / "tinytmpl", tmp_path / "tinytmpl")
    base = commit(path, "base")
    git(path, "checkout", "-q", "-b", "change")
    source = path / "tinytmpl" / "parser.py"
    source.write_text(
        source.read_text().replace("def render_template(text", "def render_template(body")
    )
    head = commit(path, "change")
    git(path, "checkout", "-q", "main")
    return path, head, base


def test_pull_request(tmp_path: Path, config: Config) -> None:
    path, head, base = pull_project(tmp_path)
    repo = GitRepo.open(str(path))
    honest = PullRequest(
        number=1, title="Rename a parameter of render_template", base=base, head=head,
        body="Changes `render_template()` in `tinytmpl/parser.py`. Fixes #3",
        issues={3: IssueInfo(number=3, title="Bad name", state="open")},
    )  # fmt: skip
    result = triage_pr(repo, honest, config)
    assert result.verdict and result.verdict.state is QueueState.READY
    assert "Changes code but no tests." in result.verdict.observations
    assert "Bad name" in render_pr_card(result)

    wrong = PullRequest(
        number=2, title="Fix critical overflow in decode_utf16", base=base, head=head,
        body="Fixes a crash in `decode_utf16()` in `tinytmpl/unicode.py`, see #404",
        issues={404: IssueInfo(number=404, exists=False)},
    )  # fmt: skip
    result = triage_pr(repo, wrong, config)
    assert result.verdict and result.verdict.state is QueueState.INVALID_CLAIMS
    statuses = {c["status"] for c in result.extra["claims"]}
    assert ClaimStatus.NOT_FOUND in statuses and ClaimStatus.MISMATCH in statuses
