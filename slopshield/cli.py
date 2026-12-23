"""The ``slopshield`` command."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Sequence
from importlib import resources
from pathlib import Path

from . import __version__, sandbox
from .card import render_card
from .config import Config, ConfigError, load_config
from .gitrepo import GitError, GitRepo
from .intake import parse_report
from .osv import query_package
from .pipeline import Source, triage
from .store import RESOLUTIONS, Store

EXIT_ERROR = 2


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="slopshield", description="Verify before you read.")
    root.add_argument("--version", action="version", version=f"slopshield {__version__}")
    commands = root.add_subparsers(dest="command", required=True)

    run = commands.add_parser("triage", help="triage one report")
    run.add_argument("report", help="markdown, text or GitHub advisory JSON file, or - for stdin")
    run.add_argument("--repo", required=True, help="local path, git URL or owner/name on GitHub")
    run.add_argument(
        "--ref", help="commit, tag or version to check (default: what the report names)"
    )
    run.add_argument(
        "--config", type=Path, help="config file (default: slopshield.yml in the repo)"
    )
    run.add_argument("--title", help="title, if the file has none")
    run.add_argument("--reporter", help="reporter's handle, for the history in this project")
    run.add_argument(
        "--expect", metavar="REGEX", help="output that proves a bug that doesn't crash"
    )
    run.add_argument("--no-repro", action="store_true", help="don't run the proof of concept")
    run.add_argument(
        "--no-bisect", action="store_true", help="don't look for the introducing commit"
    )
    run.add_argument("--drafts", action="store_true", help="also write the drafts")
    run.add_argument("--allow-rootful", action="store_true",
                     help="accept a root Docker daemon without gVisor (weaker isolation)")  # fmt: skip
    run.add_argument("--no-store", action="store_true", help="keep nothing on disk")
    run.add_argument("--json", action="store_true", help="print the full result as JSON")
    run.add_argument("-o", "--output", type=Path, help="write to a file instead of the terminal")

    queue = commands.add_parser("queue", help="list open reports by priority")
    queue.add_argument("--state", help="only this state, or 'resolved'")
    show = commands.add_parser("show", help="print a stored card")
    show.add_argument("id")
    resolve = commands.add_parser("resolve", help="record the outcome of a report")
    resolve.add_argument("id")
    resolve.add_argument("resolution", choices=[*RESOLUTIONS, "reopen"])

    box = commands.add_parser("sandbox", help="check or build the sandbox")
    box.add_argument("action", choices=["check", "build"])
    box.add_argument("--allow-rootful", action="store_true",
                     help="accept a root Docker daemon without gVisor (weaker isolation)")  # fmt: skip
    box.add_argument("--mirror", metavar="URL",
                     help="Debian mirror for 'build', if the default one is slow")  # fmt: skip

    config = commands.add_parser("config", help="validate a slopshield.yml")
    config.add_argument("path", type=Path)

    serve = commands.add_parser("serve", help="run the GitHub App and dashboard")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8080)
    commands.add_parser("action", help="entry point of the GitHub Action")
    return root


def main(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        return int(COMMANDS[args.command](args))
    except (GitError, ConfigError, ValueError, OSError) as exc:
        print(f"slopshield: {exc}", file=sys.stderr)
        return EXIT_ERROR


def _triage(args: argparse.Namespace) -> int:
    text = (
        sys.stdin.read() if args.report == "-" else Path(args.report).read_text("utf-8", "replace")
    )
    if not text.strip():
        raise ValueError("the report is empty")
    token = os.environ.get("GITHUB_TOKEN")
    repo = GitRepo.open(args.repo, token=token)
    config = load_config(repo, args.config)
    apply_flags(config, args)
    report = parse_report(
        text,
        title=args.title,
        project=config.project.name or repo.name,
        summary_max_words=config.policies.summary_max_words,
        # The same text triaged again replaces its earlier entry instead of matching it.
        source_id=hashlib.sha256(text.encode()).hexdigest()[:16],
        reporter=args.reporter,
    )
    if args.reporter:
        report.reporter = args.reporter
    store = None if args.no_store else Store()
    result = triage(
        repo, report, config, ref=args.ref, store=store, sources=cli_sources(config),
        save=not args.no_store,
    )  # fmt: skip
    output = result.model_dump_json(indent=2) + "\n" if args.json else render_card(result)
    if args.output:
        args.output.write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)
    return 0


def apply_flags(config: Config, args: argparse.Namespace) -> None:
    if args.expect:
        config.poc.expect = args.expect
    if args.no_repro:
        config.stages.reproduce = False
    if args.no_bisect:
        config.stages.bisect = False
    if args.drafts:
        config.stages.drafts = True
    if args.allow_rootful:
        config.sandbox.allow_rootful = True


def cli_sources(config: Config) -> dict[str, Source]:
    package = config.project.package
    if config.dedup.osv and package:
        return {"OSV.dev": lambda: query_package(package.ecosystem, package.name)}
    return {}


def _queue(args: argparse.Namespace) -> int:
    rows = Store().reports(state=args.state)
    if not rows:
        print("The queue is empty.")
    for row in rows:
        print(f"{row.id}  {row.priority:3d}  {row.state:16}  {row.repo}  {row.title[:70]}")
    return 0


def _show(args: argparse.Namespace) -> int:
    row = Store().get(args.id)
    if row is None:
        raise ValueError(f"no report with id {args.id}")
    print(row.card)
    return 0


def _resolve(args: argparse.Namespace) -> int:
    value = None if args.resolution == "reopen" else args.resolution
    if not Store().resolve(args.id, value):
        raise ValueError(f"no report with id {args.id}")
    print(f"{args.id}: {args.resolution}")
    return 0


def _sandbox(args: argparse.Namespace) -> int:
    try:
        engine = sandbox.find_engine(args.allow_rootful)
    except sandbox.SandboxUnavailable as exc:
        print("No usable sandbox:", file=sys.stderr)
        for problem in str(exc).split("; podman: "):
            shown = problem if problem.startswith("docker: ") else f"podman: {problem}"
            print(f"  - {shown}", file=sys.stderr)
        print("Everything except running proofs of concept works without it.", file=sys.stderr)
        return 1
    print(f"Engine: {engine.description}")
    if args.action == "build":
        dockerfile = resources.files("slopshield").joinpath("sandbox.Dockerfile").read_bytes()
        return _build(engine.binary, dockerfile, args.mirror)
    ready = sandbox.image_exists(engine, sandbox.DEFAULT_IMAGE)
    print(
        f"Image {sandbox.DEFAULT_IMAGE}: {'ready' if ready else 'missing, run: slopshield sandbox build'}"
    )
    return 0 if ready else 1


def _build(binary: str, dockerfile: bytes, mirror: str | None) -> int:
    free = shutil.disk_usage(Path.home()).free / 1e9
    if free < 5:
        print(
            f"Warning: only {free:.1f} GB of disk space is free. The image needs about 2 GB, and "
            "a full disk can damage the engine's own files.",
            file=sys.stderr,
        )
    print("Building the sandbox image. It downloads about 200 MB of compilers and tools.")
    command = [binary, "build", "-t", sandbox.DEFAULT_IMAGE]
    if mirror:
        if not re.fullmatch(r"https?://[\w.:/-]+", mirror):
            raise ValueError("--mirror must be a URL such as http://ftp.fr.debian.org/debian")
        command += ["--build-arg", f"MIRROR={mirror.rstrip('/')}"]
    code = subprocess.run([*command, "-"], input=dockerfile, check=False).returncode
    if code == 0:
        print(f"Image {sandbox.DEFAULT_IMAGE}: ready")
        return 0
    print(
        "\nThe build failed. The usual reasons:\n"
        "  - Slow or broken connection: run the same command again, it keeps what it downloaded.\n"
        "    If it is always slow, add --mirror http://ftp.fr.debian.org/debian or another mirror\n"
        "    from https://www.debian.org/mirror/list\n"
        "  - 'Read-only file system' or 'Input/output error': the disk is full. Free some space,\n"
        "    restart the engine and try again.\n"
        f"  - 'exec format error': the base image is damaged. Run: {Path(binary).name} rmi "
        "debian:trixie-slim",
        file=sys.stderr,
    )
    return code


def _config(args: argparse.Namespace) -> int:
    from .config import parse_config

    config = parse_config(args.path.read_text(encoding="utf-8"), str(args.path))
    print(json.dumps(config.model_dump(mode="json"), indent=2))
    return 0


def _serve(args: argparse.Namespace) -> int:
    try:
        import uvicorn

        from .server.app import create_app
    except ImportError as exc:
        raise ValueError(f"the server needs: pip install 'slopshield[server]' ({exc})") from exc
    uvicorn.run(create_app(), host=args.host, port=args.port)
    return 0


def _action(args: argparse.Namespace) -> int:
    from .action import run

    return run()


COMMANDS = {
    "triage": _triage,
    "queue": _queue,
    "show": _show,
    "resolve": _resolve,
    "sandbox": _sandbox,
    "config": _config,
    "serve": _serve,
    "action": _action,
}

if __name__ == "__main__":
    sys.exit(main())
