"""The background worker: one job at a time, because builds are heavy."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from typing import Any

import httpx

from ..github import App
from ..gitrepo import GitRepo
from ..jobs import Outcome, run_job
from ..store import Store
from .settings import Settings

log = logging.getLogger("slopshield.worker")


class Worker:
    def __init__(
        self,
        store: Store,
        app: App,
        settings: Settings,
        open_repo: Callable[[str, str], GitRepo] | None = None,
    ) -> None:
        self.store = store
        self.app = app
        self.settings = settings
        self.open_repo = open_repo or (lambda name, token: GitRepo.open(name, token=token))
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, name="slopshield-worker", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                busy = self.run_once()
            except Exception:
                log.exception("the worker could not read the job queue")
                busy = False
            if not busy:
                self._stop.wait(2)

    def run_once(self) -> bool:
        """Run the next job. False if there was none."""
        job = self.store.next_job()
        if job is None:
            return False
        payload = job.payload
        try:
            outcome = self.handle(payload)
        except Exception as exc:
            log.exception("job %s failed (%s %s)", job.id, payload.get("repo"), payload.get("kind"))
            # Our own errors explain themselves. For others the type is often the only clue.
            own = type(exc).__module__.startswith("slopshield.")
            self.store.finish_job(
                job.id, (str(exc) if own else f"{type(exc).__name__}: {exc}")[:500]
            )
        else:
            self.store.finish_job(job.id)
            if outcome is not None:
                self.notify(outcome)
        return True

    def handle(self, payload: dict[str, Any]) -> Outcome | None:
        repo_name = str(payload["repo"])
        api = self.app.for_repo(repo_name)
        requested_by = payload.get("requested_by")
        if requested_by and api.permission(str(requested_by)) not in ("admin", "write"):
            log.info("ignored a command from someone without write access to %s", repo_name)
            return None
        repo = self.open_repo(repo_name, api.token or "")
        return run_job(str(payload["kind"]), str(payload["target"]), api, repo, self.store)

    def notify(self, outcome: Outcome) -> None:
        """Tell the maintainers that a card is ready. Holds a link and no report content."""
        if not self.settings.notify_url:
            return
        result = outcome.result
        link = f"{self.settings.public_url}/reports/{result.id}"
        text = f"SlopShield: a new card for {result.repo} is ready: {link}"
        try:
            httpx.post(self.settings.notify_url, json={"text": text}, timeout=10).raise_for_status()
        except httpx.HTTPError as exc:
            log.warning("could not send the notification: %s", type(exc).__name__)
