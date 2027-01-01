"""The FastAPI service: GitHub webhooks and the maintainer-only dashboard."""

from __future__ import annotations

import hmac
import json
import logging
import re
import secrets
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlencode

import httpx
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from markdown_it import MarkdownIt
from markupsafe import Markup
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.sessions import SessionMiddleware

from .. import __version__
from ..card import NEXT_STEP, STATE_LABEL
from ..drafts import reply
from ..github import App
from ..models import TriageResult
from ..store import RESOLUTIONS, JobRow, ReportRow, Store, now
from .settings import Settings
from .webhooks import to_job, valid_signature
from .worker import Worker

log = logging.getLogger("slopshield.server")
HERE = Path(__file__).parent
MAX_BODY = 25_000_000  # GitHub caps webhook payloads at 25 MB
ROLES = {"admin": {"admin"}, "write": {"admin", "write"}}
REPRO_LABEL = {
    "reproduced": "Reproduced",
    "not_reproduced": "Did not reproduce",
    "build_failed": "Build failed",
    "no_poc": "None given",
    "skipped": "Not run",
}
ERROR_TITLE = {
    400: "That didn't work",
    403: "That didn't work",
    404: "Not found",
    502: "GitHub could not be reached",
}
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
        "img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


class LoginRequired(Exception):
    """Send the visitor to the login page."""


class Access:
    """Who may see which repository. Answers are cached for five minutes."""

    def __init__(self, app: App, role: str) -> None:
        self.app = app
        self.allowed = ROLES[role]
        self._cache: dict[tuple[str, str], tuple[float, bool]] = {}

    def can_see(self, login: str, repo: str) -> bool:
        key = (login, repo)
        cached = self._cache.get(key)
        if cached and cached[0] > time.time():
            return cached[1]
        try:
            allowed = self.app.for_repo(repo).permission(login) in self.allowed
        except (httpx.HTTPError, ValueError, KeyError):
            log.warning("could not check access to %s", repo)
            return False
        self._cache[key] = (time.time() + 300, allowed)
        return allowed


def render_markdown(card: str) -> Markup:
    """Card to HTML. Raw HTML is off; only our own <details> lines outside code are turned on."""
    nonce = secrets.token_hex(16)
    lines: list[str] = []
    fence = ""
    for line in card.splitlines():
        ticks = re.match(r"(`{3,})", line)
        if fence:
            if line.strip() == fence:
                fence = ""
        elif ticks:
            fence = ticks.group(1)
        elif line == "<details>":
            line = f"{nonce}open"
        elif line == "</details>":
            line = f"\n{nonce}close\n"
        elif match := re.fullmatch(r"<summary>([^<>]*)</summary>", line):
            line = f"\n{nonce}start{match.group(1)}{nonce}end\n"
        lines.append(line)
    html = MarkdownIt("commonmark", {"html": False}).enable("table").render("\n".join(lines))
    html = html.replace(f"<p>{nonce}open</p>", "<details>")
    html = html.replace(f"<p>{nonce}close</p>", "</details>")
    html = html.replace(f"<p>{nonce}start", "<summary>").replace(f"{nonce}end</p>", "</summary>")
    html = html.replace("<a href=", '<a rel="noreferrer noopener" href=')
    return Markup(html)  # noqa: S704 - markdown-it escapes everything the card quotes


def card_body(card: str) -> str:
    """The card without its title, verdict and next step, which the page shows on its own."""
    lines = card.splitlines()
    for number, line in enumerate(lines[:14]):
        if line.startswith("> "):
            rest = lines[number + 1 :]
            while rest and (not rest[0].strip() or rest[0].startswith("**Next step:**")):
                rest = rest[1:]
            return "\n".join(rest)
    return card


def ago(when: datetime) -> str:
    seconds = max(0, int((now() - when).total_seconds()))
    for size, unit in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size:
            count = seconds // size
            return f"{count} {unit}{'' if count == 1 else 's'} ago"
    return "just now"


def key_facts(result: dict[str, Any]) -> list[tuple[str, str]]:
    """The few results a maintainer looks for first."""
    facts: list[tuple[str, str]] = []
    verification = result.get("verification") or {}
    checked = [
        c for c in verification.get("claims") or []
        if c["kind"] != "behavior" and c["status"] != "unverifiable"
    ]  # fmt: skip
    if checked:
        good = sum(c["status"] == "verified" for c in checked)
        facts.append(("Claims found in the code", f"{good} of {len(checked)}"))
    repro = result.get("repro") or {}
    against = len(verification.get("facts") or [])
    if against and repro.get("outcome") != "reproduced":
        facts.append(("Facts against it", str(against)))
    if repro:
        facts.append(("Proof of concept", REPRO_LABEL.get(repro["outcome"], repro["outcome"])))
    bisect = result.get("bisect") or {}
    if bisect.get("first_affected_tag"):
        last = bisect.get("last_affected_tag")
        first = bisect["first_affected_tag"]
        facts.append(
            ("Releases affected", first if last in (None, first) else f"{first} to {last}")
        )
    severity = result.get("severity")
    if severity:
        facts.append(("Severity (draft)", f"{severity['score']} {severity['rating']}"))
    similar = (result.get("dedup") or {}).get("candidates") or []
    if similar:
        facts.append(("Similar known issues", str(len(similar))))
    return facts


def job_for(row: ReportRow) -> dict[str, Any] | None:
    """The job that checks this report again, if it came from GitHub."""
    kinds = {"github_issue": "issue", "github_advisory": "advisory", "github_pr": "pull_request"}
    kind = kinds.get(row.source)
    if kind is None or not row.source_id:
        return None
    return {"repo": row.repo, "kind": kind, "target": row.source_id.removeprefix("#")}


def create_app(
    settings: Settings | None = None,
    store: Store | None = None,
    github: App | None = None,
    client: httpx.AsyncClient | None = None,
) -> FastAPI:
    settings = settings or Settings.from_env()
    store = store or Store()
    github = github or App(settings.app_id, settings.private_key)
    access = Access(github, settings.dashboard_role)
    worker = Worker(store, github, settings)
    templates = Jinja2Templates(directory=HERE / "templates")
    templates.env.globals.update(state_label=STATE_LABEL, next_step=NEXT_STEP, version=__version__)
    templates.env.filters["ago"] = ago

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        if settings.worker:
            worker.start()
        yield
        worker.stop()

    app = FastAPI(
        title="SlopShield", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None
    )
    app.state.worker = worker
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")

    @app.middleware("http")
    async def headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        return response

    app.add_middleware(
        SessionMiddleware,
        secret_key=settings.session_secret,
        session_cookie="slopshield",
        max_age=8 * 3600,
        same_site="lax",
        https_only=settings.secure,
    )

    @app.exception_handler(LoginRequired)
    async def ask_login(request: Request, _: Exception) -> Response:
        if request.headers.get("HX-Request"):
            return Response(status_code=401, headers={"HX-Redirect": "/login"})
        return RedirectResponse("/login", status_code=303)

    @app.exception_handler(StarletteHTTPException)
    async def error_page(request: Request, exc: StarletteHTTPException) -> Response:
        """A page for people, JSON for GitHub and scripts."""
        if "text/html" not in request.headers.get("accept", ""):
            return await http_exception_handler(request, exc)
        context = {
            "login": request.session.get("login"),
            "csrf": request.session.get("csrf", ""),
            "title": ERROR_TITLE.get(exc.status_code, "Something went wrong"),
            "detail": exc.detail,
        }
        return templates.TemplateResponse(
            request, "error.html", context, status_code=exc.status_code
        )

    def user(request: Request) -> str:
        login = request.session.get("login")
        if not login:
            raise LoginRequired
        return str(login)

    def visible(login: str) -> list[str]:
        return [r for r in store.repos() if access.can_see(login, r)]

    def jobs_for(login: str) -> list[dict[str, Any]]:
        """Checks that wait, run or failed. Only ids are shown, never report text."""
        out = []
        seen: set[tuple[str, ...]] = set()
        for job in store.open_jobs():
            payload = job.payload
            key = tuple(str(payload.get(k)) for k in ("repo", "kind", "target"))
            if key in seen:  # only the newest try of the same report
                continue
            seen.add(key)
            repo = str(payload.get("repo", ""))
            if not repo or not access.can_see(login, repo):
                continue
            kind = str(payload.get("kind", "")).replace("_", " ")
            out.append(
                {
                    "id": job.id,
                    "repo": repo,
                    "what": f"{kind} {payload.get('target', '')}",
                    "status": job.status,
                    "error": job.error,
                    "created_at": job.created_at,
                }
            )
        return out

    def job_of(login: str, job_id: int) -> JobRow:
        job = store.get_job(job_id)
        if job is None or job.status != "failed" or not job.payload:
            raise HTTPException(404, "This check is no longer waiting for an answer.")
        if not access.can_see(login, str(job.payload.get("repo", ""))):
            raise HTTPException(404, "This check is no longer waiting for an answer.")
        return job

    def report_for(login: str, report_id: str) -> ReportRow:
        row = store.get(report_id)
        # The same answer for "missing" and "not yours", so ids can't be probed.
        if row is None or not access.can_see(login, row.repo):
            raise HTTPException(
                404, "There is no such report, or your account does not maintain its repository."
            )
        return row

    # -- webhooks ------------------------------------------------------------------------------

    @app.post("/webhook")
    async def webhook(request: Request) -> dict[str, str]:
        length = request.headers.get("content-length", "")
        if length.isdigit() and int(length) > MAX_BODY:
            raise HTTPException(413, "Payload too large")
        chunks: list[bytes] = []
        size = 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > MAX_BODY:
                raise HTTPException(413, "Payload too large")
            chunks.append(chunk)
        body = b"".join(chunks)
        signature = request.headers.get("X-Hub-Signature-256")
        if not valid_signature(settings.webhook_secret, body, signature):
            raise HTTPException(401, "Bad signature")
        delivery = request.headers.get("X-GitHub-Delivery")
        if not delivery:
            raise HTTPException(400, "No delivery id")
        try:
            payload = json.loads(body)
            event = request.headers.get("X-GitHub-Event", "")
            job = to_job(event, payload, settings.security_label)
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise HTTPException(400, "Unexpected payload") from exc
        if job is None:
            return {"status": "ignored"}
        queued = await run_in_threadpool(store.enqueue, delivery[:80], job)
        return {"status": "queued" if queued else "already queued"}

    @app.get("/healthz")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    # -- login ---------------------------------------------------------------------------------

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request) -> Response:
        return templates.TemplateResponse(request, "login.html", {"login": None})

    @app.get("/login/github")
    def login_github(request: Request) -> Response:
        state = secrets.token_urlsafe(32)
        request.session["oauth_state"] = state
        query = urlencode(
            {
                "client_id": settings.oauth_client_id,
                "redirect_uri": f"{settings.public_url}/callback",
                "state": state,
            }
        )
        return RedirectResponse(f"https://github.com/login/oauth/authorize?{query}", 303)

    @app.get("/callback")
    async def callback(request: Request, code: str = "", state: str = "") -> Response:
        expected = request.session.pop("oauth_state", "")
        if not code or not expected or not hmac.compare_digest(expected.encode(), state.encode()):
            raise HTTPException(400, "The login expired or was changed. Please try again.")
        own = client is None
        http = client or httpx.AsyncClient(timeout=20)
        try:
            answer = await http.post(
                "https://github.com/login/oauth/access_token",
                headers={"Accept": "application/json"},
                data={
                    "client_id": settings.oauth_client_id,
                    "client_secret": settings.oauth_client_secret,
                    "code": code,
                    "redirect_uri": f"{settings.public_url}/callback",
                },
            )
            token = answer.json().get("access_token") if answer.status_code == 200 else None
            if not token:
                raise HTTPException(400, "GitHub did not accept the login. Please try again.")
            # The token is used once to learn who this is, and is not kept.
            me = await http.get(
                "https://api.github.com/user",
                headers={
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/vnd.github+json",
                },
            )
            me.raise_for_status()
            name = str(me.json()["login"])
        except httpx.HTTPError as exc:
            raise HTTPException(502, "GitHub could not be reached. Please try again.") from exc
        finally:
            if own:
                await http.aclose()
        request.session.clear()
        request.session["login"] = name
        request.session["csrf"] = secrets.token_urlsafe(32)
        return RedirectResponse("/", 303)

    def check_csrf(request: Request, token: str) -> None:
        expected = str(request.session.get("csrf", ""))
        if not expected or not hmac.compare_digest(expected.encode(), token.encode()):
            raise HTTPException(403, "This page is out of date. Reload it and try again.")

    @app.post("/logout")
    def logout(request: Request, csrf: Annotated[str, Form()] = "") -> Response:
        check_csrf(request, csrf)
        request.session.clear()
        return RedirectResponse("/login", 303)

    # -- dashboard -----------------------------------------------------------------------------

    @app.get("/", response_class=HTMLResponse)
    def queue(request: Request, state: str = "", repo: str = "") -> Response:
        login = user(request)
        repos = visible(login)
        chosen = [repo] if repo in repos else repos
        rows = store.reports(repos=chosen, state=state or None) if chosen else []
        clusters: dict[str, list[ReportRow]] = {}
        for row in rows:
            clusters.setdefault(_cluster(row), []).append(row)
        context: dict[str, Any] = {
            "login": login,
            "csrf": request.session.get("csrf", ""),
            "clusters": list(clusters.values()),
            "state": state,
            "repo": repo if repo in repos else "",
            "repos": repos,
            "states": STATE_LABEL,
            "counts": store.counts(chosen),
            "jobs": jobs_for(login),
            "security_label": settings.security_label,
        }
        name = "_queue.html" if request.headers.get("HX-Target") == "queue" else "queue.html"
        return templates.TemplateResponse(request, name, context)

    @app.get("/reports/{report_id}", response_class=HTMLResponse)
    def report(request: Request, report_id: str) -> Response:
        login = user(request)
        row = report_for(login, report_id)
        repro = row.result.get("repro") or {}
        answer = ""
        if row.kind == "report" and not row.resolution:
            answer = reply(TriageResult.model_validate(row.result))
        again = job_for(row)
        return templates.TemplateResponse(
            request,
            "report.html",
            {
                "login": login,
                "csrf": request.session.get("csrf", ""),
                "row": row,
                "card": render_markdown(card_body(row.card)),
                "headline": row.result["verdict"]["headline"].replace("`", ""),
                "facts": key_facts(row.result),
                "reply": answer,
                "can_recheck": again is not None,
                "checking": again is not None
                and any(
                    j.status != "failed" and all(j.payload.get(k) == v for k, v in again.items())
                    for j in store.open_jobs()
                ),
                "resolutions": RESOLUTIONS,
                "has_log": bool(repro.get("log_path")),
                "source_url": _safe_url(row.result["report"].get("source_url")),
            },
        )

    @app.get("/reports/{report_id}/log", response_class=PlainTextResponse)
    def report_log(request: Request, report_id: str) -> str:
        row = report_for(user(request), report_id)
        repro = row.result.get("repro") or {}
        parts = [
            f"== {name}\n{repro.get(name) or ''}" for name in ("script", "build_log", "run_log")
        ]
        return "\n\n".join(parts)

    @app.post("/reports/{report_id}/resolution")
    def resolve(
        request: Request,
        report_id: str,
        resolution: Annotated[str, Form()],
        csrf: Annotated[str, Form()] = "",
    ) -> Response:
        login = user(request)
        check_csrf(request, csrf)
        row = report_for(login, report_id)
        if resolution not in (*RESOLUTIONS, "reopen"):
            raise HTTPException(400, "Unknown resolution")
        store.resolve(row.id, None if resolution == "reopen" else resolution)
        return RedirectResponse(f"/reports/{row.id}", 303)

    @app.post("/reports/{report_id}/recheck")
    def recheck(request: Request, report_id: str, csrf: Annotated[str, Form()] = "") -> Response:
        login = user(request)
        check_csrf(request, csrf)
        row = report_for(login, report_id)
        job = job_for(row)
        if job is None:
            raise HTTPException(
                400, "Only reports that came from GitHub can be checked again here."
            )
        store.request(job)
        return RedirectResponse(f"/reports/{row.id}", 303)

    @app.post("/jobs/{job_id}/{action}")
    def answer_job(
        request: Request, job_id: int, action: str, csrf: Annotated[str, Form()] = ""
    ) -> Response:
        login = user(request)
        check_csrf(request, csrf)
        job = job_of(login, job_id)
        if action not in ("retry", "dismiss"):
            raise HTTPException(404, "Not found")
        if action == "retry":
            # requested_by stays in the payload, so the worker checks that person again.
            store.request(dict(job.payload))
        store.close_failed(job_id)
        return RedirectResponse("/", 303)

    return app


def _cluster(row: ReportRow) -> str:
    """Reports in a cluster point at ``local:<id>`` of the first one, which points at itself."""
    return f"{row.repo} {row.cluster_id.removeprefix('local:')}"


def _safe_url(url: str | None) -> str | None:
    return url if url and url.startswith("https://github.com/") else None
