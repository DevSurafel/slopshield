from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from slopshield.cli import main

from .conftest import FIXTURES, Project

REPORTS = FIXTURES / "reports"


def test_triage_store_and_resolve(c_project: Project, capsys: pytest.CaptureFixture[str]) -> None:
    args = [
        "triage",
        str(REPORTS / "heap_overflow.md"),
        "--repo",
        str(c_project.path),
        "--no-repro",
    ]
    assert main(args) == 0
    assert "## Triage: Heap buffer overflow" in capsys.readouterr().out
    assert main([*args, "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["verdict"]["state"] == "ready_for_human"
    assert main(["queue"]) == 0
    assert data["id"] in capsys.readouterr().out
    assert main(["show", data["id"]]) == 0
    assert main(["resolve", data["id"], "accepted"]) == 0
    capsys.readouterr()
    main(["queue"])
    assert "empty" in capsys.readouterr().out


def test_no_store_leaves_nothing(c_project: Project, home: Path, tmp_path: Path) -> None:
    out = tmp_path / "card.md"
    args = ["triage", str(REPORTS / "recursion.md"), "--repo", str(c_project.path)]
    assert main([*args, "--no-repro", "--no-store", "-o", str(out)]) == 0
    assert out.read_text().startswith("## Triage")
    assert not list(home.rglob("*.sqlite3")) and not list(home.rglob("*.log"))


def test_errors_are_one_line(
    c_project: Project, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    empty = tmp_path / "empty.md"
    empty.write_text(" \n")
    good = str(REPORTS / "recursion.md")
    for args in (
        ["triage", "missing.md", "--repo", str(c_project.path)],
        ["triage", str(empty), "--repo", str(c_project.path)],
        ["triage", good, "--repo", str(tmp_path)],
        ["triage", good, "--repo", str(c_project.path), "--ref", "nope", "--no-repro"],
        ["show", "nope"],
    ):
        assert main(args) == 2
        error = capsys.readouterr().err
        assert error.startswith("slopshield: ") and "Traceback" not in error


@pytest.mark.live
@pytest.mark.skipif(os.environ.get("SLOPSHIELD_LIVE") != "1", reason="set SLOPSHIELD_LIVE=1")
def test_live_osv() -> None:
    from slopshield.osv import query_package

    issues = query_package("PyPI", "jinja2")
    assert any(i.id.startswith("GHSA-") for i in issues)


@pytest.mark.live
@pytest.mark.skipif(os.environ.get("SLOPSHIELD_LIVE") != "1", reason="set SLOPSHIELD_LIVE=1")
def test_live_sentence_transformers() -> None:
    from slopshield.config import DedupConfig
    from slopshield.embeddings import get_embedder, similarity

    embedder = get_embedder("sentence-transformers", DedupConfig().model)
    vectors = embedder.embed(
        ["heap overflow in the parser", "buffer overrun while parsing", "a cake"]
    )
    scores = similarity(vectors[0], vectors[1:])
    assert scores[0] > scores[1]
