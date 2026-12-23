"""Loading and validating slopshield.yml."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

if TYPE_CHECKING:
    from .gitrepo import GitRepo

CONFIG_NAMES = ("slopshield.yml", ".github/slopshield.yml")


class ConfigError(ValueError):
    """The configuration file is not valid."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PackageConfig(_Strict):
    ecosystem: str
    name: str


class ProjectConfig(_Strict):
    name: str | None = None
    package: PackageConfig | None = None


class BuildConfig(_Strict):
    image: str | None = None
    """Container image with the toolchain and dependencies. The sandbox has no network."""
    command: str | None = None
    instrumented: str | None = None
    test: str | None = None
    env: dict[str, str] = Field(default_factory=dict)


class PocConfig(_Strict):
    """Shell templates for running a PoC. ``{poc}`` is the path of the PoC file."""

    c: str | None = None
    cpp: str | None = None
    python: str | None = None
    javascript: str | None = None
    go: str | None = None
    rust: str | None = None
    java: str | None = None
    shell: str | None = None
    expect: str | None = None
    """Regular expression that marks wrong behavior in the output, for bugs that don't crash."""


class StagesConfig(_Strict):
    dedup: bool = True
    reproduce: bool = True
    bisect: bool = True
    severity: bool = True
    drafts: bool = False


class PoliciesConfig(_Strict):
    require_summary_paragraph: bool = False
    summary_max_words: int = 120
    require: list[Literal["poc", "version", "location"]] = ["poc", "version", "location"]


class LlmConfig(_Strict):
    provider: Literal["none", "local", "openai", "anthropic"] = "none"
    model: str | None = None
    base_url: str | None = None
    allow_cloud: bool = False
    timeout: float = 120.0


class PostingConfig(_Strict):
    """Everything is off by default. See docs/DEPLOY.md for who can read each destination."""

    advisory_comment: bool = False
    issue_comment: bool = False
    pr_comment: bool = False


class SandboxConfig(_Strict):
    memory: str = "2g"
    cpus: float = 2.0
    pids: int = 512
    workspace_size: str = "1500m"
    build_timeout: int = 900
    run_timeout: int = 60
    allow_rootful: bool = False
    """Allow a root-owned Docker daemon without gVisor. Weaker isolation; off by default."""


class BisectConfig(_Strict):
    max_seconds: int = 3600


class DedupConfig(_Strict):
    threshold: float = 0.72
    embeddings: Literal["auto", "hashing", "sentence-transformers"] = "auto"
    model: str = "sentence-transformers/all-MiniLM-L6-v2"
    osv: bool = False
    """Query api.osv.dev. Sends the package name, never report content."""


class WeightsConfig(_Strict):
    claims: float = Field(25, ge=0)
    code: float = Field(20, ge=0)
    reproduction: float = Field(30, ge=0)
    severity: float = Field(15, ge=0)
    novelty: float = Field(15, ge=0)
    completeness: float = Field(10, ge=0)
    reporter: float = Field(5, ge=0)


class Config(_Strict):
    version: Literal[1] = 1
    project: ProjectConfig = Field(default_factory=ProjectConfig)
    build: BuildConfig = Field(default_factory=BuildConfig)
    poc: PocConfig = Field(default_factory=PocConfig)
    stages: StagesConfig = Field(default_factory=StagesConfig)
    policies: PoliciesConfig = Field(default_factory=PoliciesConfig)
    llm: LlmConfig = Field(default_factory=LlmConfig)
    posting: PostingConfig = Field(default_factory=PostingConfig)
    sandbox: SandboxConfig = Field(default_factory=SandboxConfig)
    bisect: BisectConfig = Field(default_factory=BisectConfig)
    dedup: DedupConfig = Field(default_factory=DedupConfig)
    weights: WeightsConfig = Field(default_factory=lambda: WeightsConfig.model_validate({}))


def parse_config(text: str, origin: str = "slopshield.yml") -> Config:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"{origin}: not valid YAML: {exc}") from exc
    if data is None:
        return Config()
    try:
        return Config.model_validate(data)
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in e['loc']) or 'file'}: {e['msg']}" for e in exc.errors()
        )
        raise ConfigError(f"{origin}: {problems}") from exc


def load_config(repo: GitRepo, path: Path | None = None) -> Config:
    """Read the config from ``path``, else from the repository's default branch.

    A pull request or a report's commit never supplies the config, so a contributor cannot change
    the build recipe, the LLM provider or the posting rules.
    """
    if path is not None:
        return parse_config(path.read_text(encoding="utf-8"), str(path))
    head = repo.default_ref()
    for name in CONFIG_NAMES:
        blob = repo.show(head, name)
        if blob is not None:
            return parse_config(blob.decode("utf-8", "replace"), f"{name} at {head}")
    return Config()
