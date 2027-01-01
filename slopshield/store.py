"""Local storage: SQLite by default, PostgreSQL through SLOPSHIELD_DATABASE_URL."""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import JSON, DateTime, Integer, String, Text, create_engine, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from .dedup import KnownIssue, crash_key
from .gitrepo import cache_dir
from .models import ReproOutcome, ReproResult, TriageResult

_NO_REPRO = {"outcome": "skipped", "reason": ""}
RESOLUTIONS = ("accepted", "rejected", "duplicate")


def now() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


class Base(DeclarativeBase):
    pass


class ReportRow(Base):
    __tablename__ = "reports"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    repo: Mapped[str] = mapped_column(String(255), index=True)
    kind: Mapped[str] = mapped_column(String(20))
    source: Mapped[str] = mapped_column(String(40))
    source_id: Mapped[str | None] = mapped_column(String(120), index=True)
    title: Mapped[str] = mapped_column(Text)
    reporter: Mapped[str | None] = mapped_column(String(120), index=True)
    state: Mapped[str] = mapped_column(String(40), index=True)
    priority: Mapped[int] = mapped_column(Integer)
    cluster_id: Mapped[str] = mapped_column(String(160), index=True)
    resolution: Mapped[str | None] = mapped_column(String(20))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=now)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=now)
    result: Mapped[dict[str, Any]] = mapped_column(JSON)
    card: Mapped[str] = mapped_column(Text)


class JobRow(Base):
    __tablename__ = "jobs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    delivery: Mapped[str] = mapped_column(String(80), unique=True)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON)
    status: Mapped[str] = mapped_column(String(20), default="queued", index=True)
    error: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=now)
    started_at: Mapped[datetime | None] = mapped_column(DateTime)


def default_url() -> str:
    url = os.environ.get("SLOPSHIELD_DATABASE_URL")
    if url:
        return url.replace("postgresql://", "postgresql+psycopg://", 1)
    path = cache_dir() / "slopshield.sqlite3"
    if not path.exists():
        path.touch(mode=0o600)
    return f"sqlite:///{path}"


class Store:
    def __init__(self, url: str | None = None) -> None:
        url = url or default_url()
        options: dict[str, Any] = {}
        if url.startswith("sqlite"):
            options["connect_args"] = {"check_same_thread": False, "timeout": 30}
        self.engine = create_engine(url, **options)
        Base.metadata.create_all(self.engine)
        self._session = sessionmaker(self.engine, expire_on_commit=False)

    @classmethod
    def at(cls, path: Path) -> Store:
        return cls(f"sqlite:///{path}")

    @contextmanager
    def session(self) -> Iterator[Session]:
        with self._session.begin() as session:
            yield session

    # -- reports -----------------------------------------------------------------------------

    def save(self, result: TriageResult, card: str) -> str:
        """Insert, or replace the row of the same source report."""
        report = result.report
        with self.session() as session:
            row: ReportRow | None = None
            if result.id:
                row = session.get(ReportRow, result.id)
            elif report.source_id:
                row = self._by_source(session, result.repo, report.source, report.source_id)
            if row is None:
                row = ReportRow(id=result.id or uuid.uuid4().hex[:12], repo=result.repo)
                session.add(row)
            result.id = row.id
            verdict = result.verdict
            row.kind = result.kind
            row.source = report.source
            row.source_id = report.source_id
            row.title = report.title
            row.reporter = report.reporter
            row.state = verdict.state.value if verdict else "needs_info"
            row.priority = verdict.priority if verdict else 0
            row.cluster_id = (result.dedup.cluster_id if result.dedup else None) or row.id
            row.updated_at = now()
            row.result = result.model_dump(mode="json")
            row.card = card
            return row.id

    @staticmethod
    def _by_source(session: Session, repo: str, source: str, source_id: str) -> ReportRow | None:
        return session.scalars(
            select(ReportRow).where(
                ReportRow.repo == repo,
                ReportRow.source == source,
                ReportRow.source_id == source_id,
            )
        ).first()

    def get(self, report_id: str) -> ReportRow | None:
        with self.session() as session:
            return session.get(ReportRow, report_id)

    def reports(
        self, *, repos: list[str] | None = None, state: str | None = None, limit: int = 200
    ) -> list[ReportRow]:
        query = select(ReportRow).order_by(ReportRow.priority.desc(), ReportRow.updated_at.desc())
        if repos is not None:
            query = query.where(ReportRow.repo.in_(repos))
        if state == "resolved":
            query = query.where(ReportRow.resolution.is_not(None))
        elif state:
            query = query.where(ReportRow.state == state, ReportRow.resolution.is_(None))
        else:
            query = query.where(ReportRow.resolution.is_(None))
        with self.session() as session:
            return list(session.scalars(query.limit(limit)))

    def repos(self) -> list[str]:
        with self.session() as session:
            return list(session.scalars(select(ReportRow.repo).distinct().order_by(ReportRow.repo)))

    def counts(self, repos: list[str]) -> dict[str, int]:
        """Open reports per state, plus "" for all open ones and "resolved"."""
        out = {"": 0, "resolved": 0}
        query = (
            select(ReportRow.state, ReportRow.resolution.is_not(None), func.count())
            .where(ReportRow.repo.in_(repos))
            .group_by(ReportRow.state, ReportRow.resolution.is_not(None))
        )
        with self.session() as session:
            for state, resolved, number in session.execute(query):
                if resolved:
                    out["resolved"] += number
                else:
                    out[state] = out.get(state, 0) + number
                    out[""] += number
        return out

    def resolve(self, report_id: str, resolution: str | None) -> bool:
        if resolution is not None and resolution not in RESOLUTIONS:
            raise ValueError(f"resolution must be one of {', '.join(RESOLUTIONS)}")
        with self.session() as session:
            row = session.get(ReportRow, report_id)
            if row is None:
                return False
            row.resolution = resolution
            return True

    def reporter_history(self, repo: str, reporter: str | None) -> dict[str, int]:
        if not reporter:
            return {}
        with self.session() as session:
            rows = session.execute(
                select(ReportRow.resolution, func.count())
                .where(ReportRow.repo == repo, ReportRow.reporter == reporter)
                .where(ReportRow.resolution.is_not(None))
                .group_by(ReportRow.resolution)
            )
            return {str(name): int(count) for name, count in rows}

    def known_issues(
        self, repo: str, *, exclude: tuple[str, str] | None = None
    ) -> list[KnownIssue]:
        with self.session() as session:
            rows = session.scalars(select(ReportRow).where(ReportRow.repo == repo)).all()
        issues = []
        for row in rows:
            if exclude is not None and (row.source, row.source_id) == exclude:
                continue
            report = row.result["report"]
            repro = ReproResult.model_validate(row.result.get("repro") or _NO_REPRO)
            reproduced = repro.outcome is ReproOutcome.REPRODUCED
            issues.append(
                KnownIssue(
                    source="local",
                    id=row.id,
                    title=row.title,
                    text=report["text"],
                    files=report["files"],
                    functions=report["functions"],
                    cwe=report["cwe"],
                    cluster_id=row.cluster_id,
                    crash=crash_key(repro.finding) if reproduced else None,
                    introduced=(row.result.get("bisect") or {}).get("commit"),
                    parsed=True,
                )
            )
        return issues

    # -- jobs --------------------------------------------------------------------------------

    def enqueue(self, delivery: str, payload: dict[str, Any]) -> bool:
        """False if this delivery was already queued."""
        try:
            with self.session() as session:
                session.add(JobRow(delivery=delivery, payload=payload, status="queued"))
        except IntegrityError:
            return False
        return True

    def open_jobs(self) -> list[JobRow]:
        """Jobs that are waiting, running or failed, the newest first."""
        query = (
            select(JobRow)
            .where(JobRow.status.in_(("queued", "running", "failed")))
            .order_by(JobRow.id.desc())
            .limit(200)
        )
        with self.session() as session:
            return list(session.scalars(query))

    def get_job(self, job_id: int) -> JobRow | None:
        with self.session() as session:
            return session.get(JobRow, job_id)

    def request(self, payload: dict[str, Any]) -> bool:
        """Queue a check a maintainer asked for. False if the same one is already waiting."""
        same = ("repo", "kind", "target")
        for job in self.open_jobs():
            if job.status != "failed" and all(job.payload.get(k) == payload[k] for k in same):
                return False
        return self.enqueue(f"manual-{uuid.uuid4().hex}", payload)

    def close_failed(self, job_id: int) -> None:
        """Put a failed job away, and older failures of the same report with it."""
        wanted = self.get_job(job_id)
        if wanted is None:
            return
        same = ("repo", "kind", "target")
        with self.session() as session:
            for job in session.scalars(select(JobRow).where(JobRow.status == "failed")):
                if all(job.payload.get(k) == wanted.payload.get(k) for k in same):
                    job.status = "closed"
                    job.payload = {}

    def next_job(self, *, stale_after: timedelta = timedelta(hours=3)) -> JobRow | None:
        with self.session() as session:
            session.execute(
                update(JobRow)
                .where(JobRow.status == "running", JobRow.started_at < now() - stale_after)
                .values(status="queued")
            )
            query = select(JobRow).where(JobRow.status == "queued").order_by(JobRow.id).limit(1)
            job = session.scalars(query.with_for_update(skip_locked=True)).first()
            if job is None:
                return None
            job.status = "running"
            job.started_at = now()
            return job

    def finish_job(self, job_id: int, error: str | None = None) -> None:
        with self.session() as session:
            job = session.get(JobRow, job_id)
            if job is not None:
                job.status = "failed" if error else "done"
                job.error = error
                if not error:
                    job.payload = {}  # the payload can hold embargoed text; don't keep it
