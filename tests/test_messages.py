"""Error messages say what is wrong and what to do about it."""

from __future__ import annotations

import subprocess
from pathlib import Path

import httpx
import pytest

from slopshield import cli, sandbox
from slopshield.pipeline import _why


def fake_engine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, script: str) -> None:
    folder = tmp_path / "bin"
    folder.mkdir()
    (folder / "docker").write_text(f"#!/bin/sh\n{script}\n")
    (folder / "docker").chmod(0o755)
    monkeypatch.setenv("PATH", f"{folder}:/bin")
    monkeypatch.delenv("SLOPSHIELD_ENGINE", raising=False)


@pytest.mark.parametrize(
    ("script", "words"),
    [
        ("echo 'failed to connect to the docker API' >&2; exit 1", "installed, but not running"),
        ("echo 'permission denied' >&2; exit 1", "may not use it"),
    ],
)
def test_docker_problem_is_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, script: str, words: str
) -> None:
    fake_engine(tmp_path, monkeypatch, script)
    with pytest.raises(sandbox.SandboxUnavailable, match=words):
        sandbox.find_engine()


def test_missing_engine(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    assert cli.main(["sandbox", "check"]) == 1
    said = capsys.readouterr().err
    assert "docker: not installed" in said
    assert "podman: not installed" in said


def test_failed_build_explains_and_mirror_is_passed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    seen: list[list[str]] = []

    def run(command: list[str], **_: object) -> subprocess.CompletedProcess[bytes]:
        seen.append(command)
        return subprocess.CompletedProcess(command, 1)

    monkeypatch.setattr(cli.subprocess, "run", run)
    assert cli._build("docker", b"", "http://mirror.example/debian/") == 1
    assert "MIRROR=http://mirror.example/debian" in seen[0]
    assert "run the same command again" in capsys.readouterr().err
    with pytest.raises(ValueError, match="--mirror"):
        cli._build("docker", b"", "http://x/$(id)")


def test_refused_advisories_say_what_to_check() -> None:
    request = httpx.Request("GET", "https://api.github.com/")
    error = httpx.HTTPStatusError("", request=request, response=httpx.Response(403))
    assert "Repository security" in _why(error)
