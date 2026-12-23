"""Stage 4: build the project in the sandbox and run the report's proof of concept."""

from __future__ import annotations

import io
import re
import shlex
import tarfile
import tempfile
import time
import uuid
from pathlib import Path

from pydantic import BaseModel, Field

from . import sandbox
from .config import Config, SandboxConfig
from .gitrepo import GitRepo, cache_dir
from .models import Finding, ParsedReport, Poc, PocKind, ReproOutcome, ReproResult
from .oracle import forged, judge
from .recipes import SANITIZER_ENV, Recipe, choose_recipe
from .vulnclass import BY_KEY, CLASSES, VulnClass

_SETUP = re.compile(
    r"^\s*(?:sudo\s+)?(git\s+(clone|checkout|submodule|fetch)|cd\s|\./configure|(?:\./)?buildconf|"
    r"\./autogen|autoreconf|cmake\b|make\b|ninja\b|meson\b|apt(-get)?\s|brew\s|dnf\s|yum\s|"
    r"pip3?\s+install|npm\s+(install|ci|i)\b|cargo\s+build|go\s+build)"
)
_COMPILE = re.compile(r"^\s*(?:\w+=\S+\s+)*(gcc|g\+\+|cc|c\+\+|clang(\+\+)?)(-\d+)?\s")

# {poc} is the PoC source. Libraries are repeated so that static archives can depend on each other.
_C_TEMPLATE = (
    'libs=$(find . -name "*.a" -not -path "*/CMakeFiles/*" | sort)\n'
    "incs=$(find . -maxdepth 2 -type d \\( -name include -o -name src -o -name lib \\) | sed 's/^/-I/')\n"
    "{cc} {flags} -I. $incs {poc} $libs $libs {ldflags} -lm -o /work/poc/poc"
)

MAIN = """\
set -u
export HOME=/work TMPDIR=/tmp LC_ALL=C.UTF-8
umask 022
mkdir -p src poc
cd /work/src
phase() {{ # name, seconds, script
  printf '\\n@@%s:%s:start\\n' {nonce} "$1"
  timeout -k 5 "$2" sh "$3" >"/work/.slopshield/$1.log" 2>&1 </dev/null
  status=$?
  size=$(wc -c <"/work/.slopshield/$1.log")
  if [ "$size" -gt 400000 ]; then
    head -c 200000 "/work/.slopshield/$1.log"; printf '\\n[... cut ...]\\n'
    tail -c 200000 "/work/.slopshield/$1.log"
  else
    cat "/work/.slopshield/$1.log"
  fi
  printf '\\n@@%s:%s:exit=%s\\n' {nonce} "$1" "$status"
  return $status
}}
phase build {build_timeout} /work/.slopshield/build.sh || exit 0
phase compile {build_timeout} /work/.slopshield/compile.sh || exit 0
phase run {run_timeout} /work/.slopshield/run.sh
exit 0
"""


class ReproJob(BaseModel):
    """Everything needed to repeat a reproduction at another commit. Bisect stores it as JSON."""

    image: str
    recipe: str
    build: str
    env: dict[str, str] = Field(default_factory=dict)
    files: dict[str, str] = Field(default_factory=dict)
    compile: str = "true"
    run: str = ""
    vuln_class: str | None = None
    report_text: str = ""
    expect: str | None = None
    instrumented: bool = False
    sandbox: SandboxConfig = Field(default_factory=SandboxConfig)

    @property
    def script(self) -> str:
        """What the card shows: every file and command, in the order they are used."""
        parts = [f"# {name}\n{content.rstrip()}" for name, content in self.files.items()]
        if self.compile != "true":
            parts.append(f"# compile the PoC\n{self.compile}")
        parts.append(f"# run, in the project directory\n{self.run}")
        return "\n\n".join(parts)

    def cls(self) -> VulnClass | None:
        return BY_KEY.get(self.vuln_class) if self.vuln_class else None


def clean_shell(text: str) -> str:
    """Turn a console transcript into a script. Setup commands are commented out, not hidden."""
    lines = text.splitlines()
    prompted = any(re.match(r"\s*\$ \S", ln) for ln in lines)
    out: list[str] = []
    continued = False
    for line in lines:
        command = line
        if prompted and not continued:
            match = re.match(r"\s*\$ (.*)$", line)
            if match is None:
                continue  # program output
            command = match.group(1)
        if not continued and _SETUP.match(command):
            out.append(f"# skipped by SlopShield (the project is already built): {command.strip()}")
            continued = False
            continue
        out.append(command)
        continued = command.rstrip().endswith("\\")
    return "\n".join(out).strip()


def _path_setup(files: list[str]) -> str:
    folders = ["build", "build/bin", "build/src", "src", "bin", "target/debug", "."]
    path = ":".join(f"/work/src/{f}" for f in folders)
    return f"export PATH={path}:/work/poc:$PATH"


def _python_setup() -> str:
    return "export PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/work/src/src:/work/src:/work/src/lib"


def make_job(
    repo: GitRepo, ref: str, report: ParsedReport, config: Config, pocs: list[Poc] | None = None
) -> ReproJob | str:
    """Build a job from the report's PoC, or say why that isn't possible."""
    pocs = [p for p in (pocs or report.pocs) if p.complete]
    recipe = choose_recipe(repo.files(ref), config)
    if recipe is None:
        return "no build system was recognized; describe the build in slopshield.yml"
    cls = next((c for c in CLASSES if c.title == report.vuln_class), None)
    env = dict(SANITIZER_ENV) if recipe.language == "c" and recipe.instrumented else {}
    leaks = int(cls is not None and cls.key == "memory-leak")
    env["ASAN_OPTIONS"] = (
        f"detect_leaks={leaks}:abort_on_error=0:allocator_may_return_null=1:"
        "handle_abort=1:handle_sigfpe=1:handle_sigill=1"
    )
    env["UBSAN_OPTIONS"] = "print_stacktrace=1"
    env.update(config.build.env)

    files = {f"poc/{p.filename}": p.content for p in pocs}
    compile_, run_ = plan_run(pocs, recipe, config)
    return ReproJob(
        image=config.build.image or sandbox.DEFAULT_IMAGE,
        recipe=recipe.name,
        build=recipe.command,
        env=env,
        files=files,
        compile=compile_,
        run=run_,
        vuln_class=cls.key if cls else None,
        report_text=report.text[:20000],
        expect=config.poc.expect,
        instrumented=bool(recipe.language == "c" and recipe.instrumented),
        sandbox=config.sandbox,
    )


def plan_run(pocs: list[Poc], recipe: Recipe, config: Config) -> tuple[str, str]:
    """(compile command, run command) for a set of PoC files."""
    by_kind: dict[PocKind, list[Poc]] = {}
    for poc in pocs:
        by_kind.setdefault(poc.kind, []).append(poc)
    setup = _path_setup([])

    def custom(kind: PocKind, poc: Poc) -> str | None:
        template: str | None = getattr(config.poc, kind.value)
        return template.replace("{poc}", f"/work/poc/{poc.filename}") if template else None

    for kind in (PocKind.C, PocKind.CPP):
        if kind in by_kind:
            poc = by_kind[kind][0]
            command = custom(kind, poc) or _C_TEMPLATE.format(
                cc="${CC:-cc}" if kind is PocKind.C else "${CXX:-c++}",
                flags="$CFLAGS" if kind is PocKind.C else "$CXXFLAGS",
                ldflags="$LDFLAGS",
                poc=f"/work/poc/{poc.filename}",
            )
            return command, "/work/poc/poc"

    shell = by_kind.get(PocKind.SHELL, [])
    script = "\n".join(clean_shell(p.content) for p in shell)
    script = "\n".join(ln for ln in script.splitlines() if not _COMPILE.match(ln))
    active = any(ln.strip() and not ln.strip().startswith("#") for ln in script.splitlines())
    python = by_kind.get(PocKind.PYTHON, [])
    if python:
        poc = python[0]
        line = custom(PocKind.PYTHON, poc) or f"python3 /work/poc/{poc.filename}"
        if not active or recipe.language == "python":
            return "true", f"{_python_setup()}\n{setup}\n{line}"
        if poc.filename in script:
            return "true", f"{setup}\ncp /work/poc/* . 2>/dev/null\n{script}"
        # A Python file next to shell commands for a native project is nearly always the server.
        return "true", f"{setup}\n{line} &\nsleep 1\n{script}"
    if active:
        wrapped = custom(PocKind.SHELL, shell[0])
        return (
            "true",
            wrapped or f"{_python_setup()}\n{setup}\ncp /work/poc/* . 2>/dev/null\n{script}",
        )
    runners = {
        PocKind.JAVASCRIPT: "node {poc}",
        PocKind.GO: "go run {poc}",
        PocKind.RUST: "rustc -o /work/poc/poc {poc} && /work/poc/poc",
        PocKind.JAVA: "java {poc}",
    }
    for kind, runner in runners.items():
        if kind in by_kind:
            poc = by_kind[kind][0]
            line = custom(kind, poc) or runner.replace("{poc}", f"/work/poc/{poc.filename}")
            return "true", f"{setup}\nexport NODE_PATH=/work/src\n{line}"
    return "true", ""


def _bundle(repo: GitRepo, ref: str, job: ReproJob, nonce: str, target: Path) -> None:
    repo.archive(ref, target)
    exports = "".join(f"export {k}={shlex.quote(v)}\n" for k, v in job.env.items())
    entries = {
        ".slopshield/main.sh": MAIN.format(
            nonce=nonce,
            build_timeout=job.sandbox.build_timeout,
            run_timeout=job.sandbox.run_timeout,
        ),
        ".slopshield/build.sh": f"set -e\n{exports}{job.build}\n",
        ".slopshield/compile.sh": f"set -e\n{exports}{job.compile}\n",
        ".slopshield/run.sh": f"{exports}{job.run}\n",
        **job.files,
    }
    with tarfile.open(target, "a") as tar:
        for name, content in entries.items():
            data = content.encode("utf-8", "surrogateescape")
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755
            tar.addfile(info, io.BytesIO(data))


def _phase(output: str, nonce: str, name: str) -> tuple[str, int] | None:
    match = re.search(
        rf"@@{nonce}:{name}:start\n(.*?)\n@@{nonce}:{name}:exit=(\d+)\n", output, re.S
    )
    return (match.group(1), int(match.group(2))) if match else None


def run_job(repo: GitRepo, ref: str, job: ReproJob, engine: sandbox.Engine) -> ReproResult:
    nonce = uuid.uuid4().hex
    started = time.monotonic()
    limit = 2 * job.sandbox.build_timeout + job.sandbox.run_timeout + 60
    with tempfile.TemporaryDirectory(prefix="slopshield-") as tmp:
        bundle = Path(tmp) / "bundle.tar"
        _bundle(repo, ref, job, nonce, bundle)
        done = sandbox.run(engine, job.image, bundle, job.sandbox, timeout=limit)
    result = ReproResult(
        outcome=ReproOutcome.BUILD_FAILED,
        reason="",
        ref=ref,
        script=job.script,
        build_command=job.build,
        recipe=job.recipe,
        sandbox=engine.description,
        seconds=round(time.monotonic() - started, 2),
    )
    build = _phase(done.output, nonce, "build")
    if build is None:
        result.build_log = done.output[-20000:]
        result.reason = (
            "the build ran out of time"
            if done.timed_out
            else "the sandbox stopped during the build"
        )
        return result
    result.build_log, status = build
    if status != 0:
        result.reason = (
            "the build ran out of time"
            if status == 124
            else f"the build exited with status {status}"
        )
        return result
    compiled = _phase(done.output, nonce, "compile")
    if compiled is None or compiled[1] != 0:
        result.outcome = ReproOutcome.NOT_REPRODUCED
        result.run_log = compiled[0] if compiled else done.output[-20000:]
        result.reason = "the PoC does not compile against this version of the project"
        result.finding = Finding(kind="poc-compile-error", detail="the PoC does not compile")
        return result
    ran = _phase(done.output, nonce, "run")
    if ran is None:
        # The container died with the PoC, most likely at the memory limit.
        tail = done.output.split(f"@@{nonce}:run:start\n", 1)[-1]
        result.run_log = tail[-200000:]
        killed = done.exit_code == 137 and not done.timed_out
        output, code, timed_out = tail, None, done.timed_out
        if killed and (cls := job.cls()) and "out-of-memory" in cls.observed:
            result.outcome = ReproOutcome.REPRODUCED
            result.finding = Finding(
                kind="out-of-memory", detail=f"used more than {job.sandbox.memory} of memory",
                in_project=True,
            )  # fmt: skip
            result.reason = "it hit the memory limit, which fits the claimed class"
            return result
    else:
        output, code = ran
        timed_out = code in (124, 137)
        result.run_log = output
        result.exit_code = code
    if forged("\n".join(job.files.values())):
        result.outcome = ReproOutcome.NOT_REPRODUCED
        result.reason = (
            "the PoC contains sanitizer text of its own, so its output can't be trusted; "
            "check it by hand"
        )
        return result
    reproduced, finding, reason = judge(
        output,
        code,
        timed_out=timed_out,
        cls=job.cls(),
        report_text=job.report_text,
        expect=job.expect,
        instrumented=job.instrumented,
    )
    result.outcome = ReproOutcome.REPRODUCED if reproduced else ReproOutcome.NOT_REPRODUCED
    result.finding = finding
    result.reason = reason
    return result


def save_logs(result: ReproResult, report_id: str) -> None:
    folder = cache_dir() / "logs"
    folder.mkdir(mode=0o700, exist_ok=True)
    path = folder / f"{report_id}.log"
    path.write_text(
        f"== script\n{result.script}\n\n== build\n{result.build_log}\n\n== run\n{result.run_log}\n",
        encoding="utf-8",
    )
    path.chmod(0o600)
    result.log_path = str(path)


def reproduce(
    repo: GitRepo,
    ref: str,
    report: ParsedReport,
    config: Config,
    pocs: list[Poc] | None = None,
) -> tuple[ReproResult, ReproJob | None, sandbox.Engine | None]:
    available = pocs if pocs is not None else report.pocs
    if not available:
        return ReproResult(
            outcome=ReproOutcome.NO_POC, reason="the report has no proof of concept"
        ), None, None  # fmt: skip
    if not any(p.complete for p in available):
        return ReproResult(
            outcome=ReproOutcome.NO_POC,
            reason="the proof of concept is a fragment that can't run by itself",
        ), None, None  # fmt: skip
    job = make_job(repo, ref, report, config, available)
    if isinstance(job, str):
        return ReproResult(outcome=ReproOutcome.SKIPPED, reason=job), None, None
    if not job.run:
        return ReproResult(
            outcome=ReproOutcome.NO_POC,
            reason="the proof of concept has only setup commands, nothing that shows the problem",
        ), None, None  # fmt: skip
    try:
        engine = sandbox.find_engine(config.sandbox.allow_rootful)
    except sandbox.SandboxUnavailable as exc:
        return (
            ReproResult(outcome=ReproOutcome.SKIPPED, reason=f"no usable sandbox: {exc}"),
            None,
            None,
        )
    if not sandbox.image_exists(engine, job.image):
        return ReproResult(
            outcome=ReproOutcome.SKIPPED,
            reason=f"the sandbox image {job.image} is missing; run: slopshield sandbox build",
        ), None, None  # fmt: skip
    return run_job(repo, ref, job, engine), job, engine
