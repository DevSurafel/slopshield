"""Build the deliberately-vulnerable fixture repositories the benchmark reproduces.

These are the ONLY things the benchmark ever builds or runs. The benchmark never writes or runs an
exploit against real-world software: the real curl data is used for static claim checking and for
version-range arithmetic only. See bench/README.md and docs/DECISIONS.md.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent.parent / "tests" / "fixtures"
CHECK = "  if(length >= CFG_NAME_MAX)\n    return NULL;\n"


def _git(path: Path, *args: str) -> None:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Bench",
        "GIT_AUTHOR_EMAIL": "bench@example.invalid",
        "GIT_COMMITTER_NAME": "Bench",
        "GIT_COMMITTER_EMAIL": "bench@example.invalid",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
    }
    subprocess.run(["git", "-C", str(path), *args], check=True, capture_output=True, env=env)


def _commit(path: Path, message: str) -> str:
    _git(path, "add", "-A")
    _git(path, "commit", "-q", "--allow-empty", "-m", message)
    return subprocess.run(
        ["git", "-C", str(path), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()


def build_cfgline(target: Path) -> tuple[Path, str]:
    """The C fixture. Returns (path, the commit that introduced the overflow)."""
    import shutil

    shutil.copytree(FIXTURES / "cfgline", target)
    _git(target, "init", "-q", "-b", "main")
    _commit(target, "Initial import")
    _git(target, "tag", "v1.0.0")
    for number in range(1, 4):
        (target / "NOTES.txt").write_text(f"note {number}\n")
        _commit(target, f"Update notes ({number})")
    source = target / "src" / "cfgline.c"
    source.write_text(source.read_text().replace(CHECK, ""))
    introduced = _commit(target, "Simplify cfg_parse_line")
    (target / "NOTES.txt").write_text("note 4\n")
    _commit(target, "Update notes (4)")
    _git(target, "tag", "v1.1.0")
    for number in range(5, 8):
        (target / "NOTES.txt").write_text(f"note {number}\n")
        _commit(target, f"Update notes ({number})")
    _git(target, "tag", "v1.2.0")
    return target, introduced


def build_tinytmpl(target: Path) -> tuple[Path, str]:
    import shutil

    shutil.copytree(FIXTURES / "tinytmpl", target)
    _git(target, "init", "-q", "-b", "main")
    introduced = _commit(target, "Initial import")
    _git(target, "tag", "0.3.0")
    return target, introduced
