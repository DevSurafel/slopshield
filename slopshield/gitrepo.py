"""Read-only access to a project's git repository.

File content is always read from git objects, never from a checkout on the host. That keeps
symlinks, hooks, filters and submodules in untrusted commits from doing anything here.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import subprocess
from functools import cached_property
from pathlib import Path

from .symbols import EXTENSIONS

MAX_BLOB = 4_000_000
_VERSION = re.compile(r"\d+(?:[._-]\d+)+|\d+")
_PRERELEASE = re.compile(
    r"(?i)(?<![a-z])(rc|a|b|alpha|beta|pre|preview|dev|nightly|snapshot)[._-]?\d*(?![a-z])"
)
_SAFE_REF = re.compile(r"^[A-Za-z0-9][\w./+-]*$")


class GitError(RuntimeError):
    """A git command failed."""


def git_env(token: str | None = None) -> dict[str, str]:
    env = dict(os.environ)
    env.update(
        GIT_TERMINAL_PROMPT="0",
        GIT_ALLOW_PROTOCOL="https:ssh:git:file",
        GIT_LFS_SKIP_SMUDGE="1",
        GIT_OPTIONAL_LOCKS="0",
        LC_ALL="C",
    )
    if token:
        # Passed through the environment so it never appears in argv, a URL or .git/config.
        basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        index = int(env.get("GIT_CONFIG_COUNT", "0"))
        env[f"GIT_CONFIG_KEY_{index}"] = "http.https://github.com/.extraheader"
        env[f"GIT_CONFIG_VALUE_{index}"] = f"AUTHORIZATION: basic {basic}"
        env["GIT_CONFIG_COUNT"] = str(index + 1)
    return env


def cache_dir() -> Path:
    root = os.environ.get("SLOPSHIELD_HOME")
    path = Path(root) if root else Path.home() / ".slopshield"
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path


def version_tuple(tag: str) -> tuple[int, ...] | None:
    """``curl-8_5_0`` -> (8, 5, 0). None if the tag has no version-like number."""
    matches = _VERSION.findall(tag)
    if not matches:
        return None
    best = max(matches, key=lambda m: len(re.split(r"[._-]", m)))
    parts = [int(p) for p in re.split(r"[._-]", best)]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def is_prerelease(tag: str) -> bool:
    return bool(_PRERELEASE.search(tag))


class GitRepo:
    def __init__(self, git_dir: Path, name: str, token: str | None = None) -> None:
        self.git_dir = git_dir
        self.name = name
        self._token = token
        self.default_branch: str | None = None
        self._trees: dict[str, list[str]] = {}
        self._tree_sets: dict[str, frozenset[str]] = {}
        self._blobs: dict[tuple[str, str], bytes | None] = {}

    # -- opening -----------------------------------------------------------------------------

    @classmethod
    def open(cls, location: str, *, token: str | None = None, fetch: bool = True) -> GitRepo:
        if location.startswith("-"):
            raise GitError("repository location must not start with '-'")
        path = Path(location).expanduser()
        if path.exists():
            done = subprocess.run(
                ["git", "-C", str(path), "rev-parse", "--absolute-git-dir"],
                capture_output=True,
                text=True,
                env=git_env(),
                check=False,
            )
            if done.returncode != 0:
                raise GitError(f"{location} is not a git repository")
            return cls(Path(done.stdout.strip()), path.resolve().name)
        if re.fullmatch(r"[\w.-]+/[\w.-]+", location):
            location = f"https://github.com/{location}"
        if not re.match(r"^(https://|ssh://|git://|file://|git@)", location):
            raise GitError(f"{location} is neither a local path nor a supported git URL")
        name = re.sub(r"\.git$", "", location.rstrip("/")).split("/")[-1]
        digest = hashlib.sha256(location.encode()).hexdigest()[:16]
        target = cache_dir() / "repos" / f"{name}-{digest}.git"
        repo = cls(target, name, token)
        if not target.exists():
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            partial = target.with_suffix(".partial")
            if partial.exists():
                import shutil

                shutil.rmtree(partial)
            done = subprocess.run(
                ["git", "clone", "--quiet", "--mirror", "--", location, str(partial)],
                capture_output=True,
                text=True,
                env=git_env(token),
                check=False,
            )
            if done.returncode != 0:
                said = done.stderr.strip()[-400:]
                hint = ""
                if re.search(
                    r"could not read Username|not found|Authentication|denied", said, re.I
                ):
                    hint = (
                        "\n  Check the name. For a private repository, set GITHUB_TOKEN, or clone it"
                        " yourself and pass the folder with --repo."
                    )
                raise GitError(f"could not clone {location}: {said}{hint}")
            partial.rename(target)
        elif fetch:
            repo.git("fetch", "--quiet", "--prune", "origin")
        return repo

    # -- plumbing ----------------------------------------------------------------------------

    def git_bytes(self, *args: str, ok: tuple[int, ...] = (0,)) -> bytes:
        done = subprocess.run(
            ["git", f"--git-dir={self.git_dir}", "-c", "core.hooksPath=/dev/null", *args],
            capture_output=True,
            env=git_env(self._token),
            cwd=str(self.git_dir),
            check=False,
        )
        if done.returncode not in ok:
            message = done.stderr.decode("utf-8", "replace").strip()[-400:]
            raise GitError(f"git {args[0]} failed: {message}")
        return done.stdout

    def git(self, *args: str, ok: tuple[int, ...] = (0,)) -> str:
        return self.git_bytes(*args, ok=ok).decode("utf-8", "replace")

    # -- refs --------------------------------------------------------------------------------

    def resolve(self, ref: str) -> str | None:
        if not _SAFE_REF.match(ref) or ".." in ref:
            return None
        out = self.git("rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}", ok=(0, 1, 128))
        return out.strip() or None

    def default_ref(self) -> str:
        """The default branch. Set ``default_branch`` where HEAD may be a contributor's commit."""
        if self.default_branch is not None:
            if self.resolve(self.default_branch) is None:
                raise GitError(f"the default branch {self.default_branch} is not in this clone")
            return self.default_branch
        for candidate in ("origin/HEAD", "HEAD", "origin/main", "origin/master", "main", "master"):
            if self.resolve(candidate):
                return candidate
        raise GitError("the repository has no commits on its default branch")

    @cached_property
    def tags(self) -> list[str]:
        return [t for t in self.git("tag", "--list").splitlines() if t]

    @cached_property
    def release_tags(self) -> list[str]:
        """Release tags, oldest version first."""
        found = [(v, t) for t in self.tags if not is_prerelease(t) and (v := version_tuple(t))]
        return [t for _, t in sorted(found)]

    def latest_release(self) -> str | None:
        """Highest release reachable from the default branch, else the highest release."""
        merged = set(self.git("tag", "--merged", self.default_ref()).splitlines())
        reachable = [t for t in self.release_tags if t in merged]
        newest = reachable or self.release_tags
        return newest[-1] if newest else None

    def tag_for_version(self, version: str) -> str | None:
        wanted = version_tuple(version)
        if wanted is None:
            return None
        exact = [t for t in self.tags if version_tuple(t) == wanted and not is_prerelease(t)]
        return min(exact, key=len) if exact else None

    # -- content -----------------------------------------------------------------------------

    def files(self, ref: str) -> list[str]:
        if ref not in self._trees:
            out = self.git_bytes("ls-tree", "-r", "-z", "--name-only", ref)
            self._trees[ref] = [p.decode("utf-8", "replace") for p in out.split(b"\0") if p]
        return self._trees[ref]

    def has_file(self, ref: str, path: str) -> bool:
        if ref not in self._tree_sets:
            self._tree_sets[ref] = frozenset(self.files(ref))
        return path in self._tree_sets[ref]

    def show(self, ref: str, path: str) -> bytes | None:
        key = (ref, path)
        if key not in self._blobs:
            blob: bytes | None = None
            if self.has_file(ref, path):
                size = self.git("cat-file", "-s", f"{ref}:{path}", ok=(0, 128)).strip()
                if size.isdigit() and int(size) <= MAX_BLOB:
                    blob = self.git_bytes("cat-file", "blob", f"{ref}:{path}")
            self._blobs[key] = blob
        return self._blobs[key]

    def text(self, ref: str, path: str) -> str | None:
        blob = self.show(ref, path)
        return None if blob is None else blob.decode("utf-8", "replace")

    def grep(
        self,
        ref: str,
        needle: str,
        *,
        word: bool = True,
        paths: list[str] | None = None,
        code: bool = False,
        limit: int = 400,
    ) -> list[tuple[str, int, str]]:
        """Fixed-string search. Returns (path, line number, line). ``code`` skips docs and logs."""
        args = ["grep", "-n", "-I", "-F", "-z", "--full-name", "-m", "50"]
        if word:
            args.append("-w")
        where = [f":(literal){p}" for p in paths or []]
        if code and not where:
            where = [f":(glob)**/*{suffix}" for suffix in EXTENSIONS]
        args += ["-e", needle, ref, "--", *where]
        out = self.git(*args, ok=(0, 1))
        hits: list[tuple[str, int, str]] = []
        prefix = f"{ref}:"
        for row in out.split("\n"):
            parts = row.split("\0")
            if len(parts) == 3 and parts[1].isdigit():
                hits.append((parts[0].removeprefix(prefix), int(parts[1]), parts[2]))
                if len(hits) >= limit:
                    break
        return hits

    def archive(self, ref: str, destination: Path, prefix: str = "src/") -> None:
        """Write a tar of the tree at ``ref``. It is only ever unpacked inside the sandbox."""
        self.git("archive", "--format=tar", f"--prefix={prefix}", "-o", str(destination), ref)

    def bare_copy(self, destination: Path) -> GitRepo:
        """A throwaway bare clone sharing objects, so bisect state never touches the original."""
        done = subprocess.run(
            ["git", "clone", "--quiet", "--bare", "--shared", str(self.git_dir), str(destination)],
            capture_output=True,
            text=True,
            env=git_env(),
            check=False,
        )
        if done.returncode != 0:
            raise GitError(f"could not copy the repository: {done.stderr.strip()[-400:]}")
        return GitRepo(destination, self.name)

    def commit_info(self, ref: str) -> tuple[str, str, str]:
        """(sha, author date, subject)"""
        out = self.git("log", "-1", "--format=%H%x00%aI%x00%s", ref).rstrip("\n").split("\0")
        return out[0], out[1], out[2]
