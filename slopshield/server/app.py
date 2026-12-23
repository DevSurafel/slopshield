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
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlencode

import httpx
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from markdown_it import MarkdownIt
from markupsafe import Markup
from starlette.concurrency import run_in_threadpool
from starlette.middleware.sessions import SessionMiddleware

from .. import __version__
from ..card import STATE_LABEL
from ..github import App
from ..store import RESOLUTIONS, ReportRow, Store
from .settings import Settings
from .webhooks import to_job, valid_signature
from .worker import Worker

log = logging.getLogger("slopshield.server")
HERE = Path(__file__).parent
MAX_BODY = 25_000_000  # GitHub caps webhook payloads at 25 MB
ROLES = {"admin": {"admin"}, "write": {"admin", "write"}}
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
    templates.env.globals.update(state_label=STATE_LABEL, version=__version__)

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

    def user(request: Request) -> str:
        login = request.session.get("login")
        if not login:
            raise LoginRequired
        return str(login)

    def visible(login: str) -> list[str]:
        return [r for r in store.repos() if access.can_see(login, r)]

    def report_for(login: str, report_id: str) -> ReportRow:
        row = store.get(report_id)
        # The same answer for "missing" and "not yours", so ids can't be probed.
        if row is None or not access.can_see(login, row.repo):
            raise HTTPException(404, "No such report")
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
            "count": len(rows),
        }
        name = "_queue.html" if request.headers.get("HX-Target") == "queue" else "queue.html"
        return templates.TemplateResponse(request, name, context)

    @app.get("/reports/{report_id}", response_class=HTMLResponse)
    def report(request: Request, report_id: str) -> Response:
        login = user(request)
        row = report_for(login, report_id)
        repro = row.result.get("repro") or {}
        return templates.TemplateResponse(
            request,
            "report.html",
            {
                "login": login,
                "csrf": request.session.get("csrf", ""),
                "row": row,
                "card": render_markdown(row.card),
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

    return app


def _cluster(row: ReportRow) -> str:
    """Reports in a cluster point at ``local:<id>`` of the first one, which points at itself."""
    return f"{row.repo} {row.cluster_id.removeprefix('local:')}"


def _safe_url(url: str | None) -> str | None:
    return url if url and url.startswith("https://github.com/") else None
