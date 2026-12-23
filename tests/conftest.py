"""Fixture projects. Each is built as a real git repository with a known history."""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest

from slopshield import sandbox
from slopshield.config import Config
from slopshield.gitrepo import GitRepo

FIXTURES = Path(__file__).parent / "fixtures"
CHECK = "  if(length >= CFG_NAME_MAX)\n    return NULL;\n"


@dataclass
class Project:
    path: Path
    introduced: str
    repo: GitRepo


def git(path: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Fixture",
        "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
        "GIT_COMMITTER_NAME": "Fixture",
        "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
    }
    done = subprocess.run(
        ["git", "-C", str(path), *args], capture_output=True, text=True, env=env, check=True
    )
    return done.stdout.strip()


def commit(path: Path, message: str) -> str:
    git(path, "add", "-A")
    git(path, "commit", "-q", "--allow-empty", "-m", message)
    return git(path, "rev-parse", "HEAD")


def new_repo(source: Path, target: Path) -> Path:
    shutil.copytree(source, target)
    git(target, "init", "-q", "-b", "main")
    return target


@pytest.fixture(autouse=True)
def home(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> Path:
    path = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("SLOPSHIELD_HOME", str(path))
    monkeypatch.delenv("SLOPSHIELD_DATABASE_URL", raising=False)
    return path


@pytest.fixture(scope="session")
def c_project(tmp_path_factory: pytest.TempPathFactory) -> Project:
    """v1.0.0 is safe. The length check is lost between v1.0.0 and v1.1.0."""
    path = new_repo(FIXTURES / "cfgline", tmp_path_factory.mktemp("c") / "cfgline")
    commit(path, "Initial import")
    git(path, "tag", "v1.0.0")
    for number in range(1, 4):
        (path / "NOTES.txt").write_text(f"note {number}\n")
        commit(path, f"Update notes ({number})")
    makefile = path / "Makefile"
    good_makefile = makefile.read_text()
    makefile.write_text("all:\n\tfalse\n")
    commit(path, "Rework the build (this revision does not build)")
    makefile.write_text(good_makefile)
    commit(path, "Repair the build")
    source = path / "src" / "cfgline.c"
    text = source.read_text()
    assert CHECK in text
    source.write_text(text.replace(CHECK, ""))
    introduced = commit(path, "Simplify cfg_parse_line")
    (path / "NOTES.txt").write_text("note 4\n")
    commit(path, "Update notes (4)")
    git(path, "tag", "v1.1.0")
    for number in range(5, 8):
        (path / "NOTES.txt").write_text(f"note {number}\n")
        commit(path, f"Update notes ({number})")
    git(path, "tag", "v1.2.0-rc1")
    git(path, "tag", "v1.2.0")
    return Project(path, introduced, GitRepo.open(str(path)))


@pytest.fixture(scope="session")
def py_project(tmp_path_factory: pytest.TempPathFactory) -> Project:
    path = new_repo(FIXTURES / "tinytmpl", tmp_path_factory.mktemp("py") / "tinytmpl")
    introduced = commit(path, "Initial import")
    git(path, "tag", "0.3.0")
    return Project(path, introduced, GitRepo.open(str(path)))


@pytest.fixture
def config() -> Config:
    """Static stages only, so unit tests never start a container."""
    found = Config()
    found.stages.reproduce = False
    found.dedup.embeddings = "hashing"
    return found


@pytest.fixture(scope="session")
def engine() -> sandbox.Engine:
    try:
        found = sandbox.find_engine(allow_rootful=True)
    except sandbox.SandboxUnavailable as exc:
        if os.environ.get("SLOPSHIELD_REQUIRE_SANDBOX") == "1":
            raise
        pytest.skip(f"no container engine: {exc}")
    if not sandbox.image_exists(found, sandbox.DEFAULT_IMAGE):
        if os.environ.get("SLOPSHIELD_REQUIRE_SANDBOX") == "1":
            raise RuntimeError("the sandbox image is missing")
        pytest.skip("the sandbox image is missing")
    return found


def report(name: str) -> str:
    return (FIXTURES / "reports" / name).read_text(encoding="utf-8")
