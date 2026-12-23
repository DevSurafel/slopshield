"""The sandbox, the oracle, recipes, and the end-to-end reproduction and bisect."""

from __future__ import annotations

import io
import tarfile
from pathlib import Path

import pytest

from slopshield import sandbox
from slopshield.config import Config, SandboxConfig
from slopshield.intake import parse_report
from slopshield.models import QueueState, ReproOutcome
from slopshield.oracle import judge
from slopshield.pipeline import triage
from slopshield.recipes import choose_recipe, detect
from slopshield.reproduce import clean_shell, make_job
from slopshield.store import Store
from slopshield.vulnclass import BY_KEY

from .conftest import Project, report

ROOTFUL = {
    "ServerVersion": "29",
    "SecurityOptions": ["name=seccomp,profile=builtin"],
    "Runtimes": {"runc": {}},
}


# -- engine rules --------------------------------------------------------------------------------


def test_root_daemon_without_gvisor_is_refused_by_default() -> None:
    assert isinstance(sandbox.judge_engine("docker", ROOTFUL, False), str)
    allowed = sandbox.judge_engine("docker", ROOTFUL, True)
    assert isinstance(allowed, sandbox.Engine) and allowed.runtime is None


def test_gvisor_and_rootless_are_accepted() -> None:
    gvisor = sandbox.judge_engine("docker", {**ROOTFUL, "Runtimes": {"runsc": {}}}, False)
    assert isinstance(gvisor, sandbox.Engine) and gvisor.runtime == "runsc"
    options = ["name=seccomp,profile=builtin", "name=rootless"]
    rootless = sandbox.judge_engine("docker", {**ROOTFUL, "SecurityOptions": options}, False)
    assert isinstance(rootless, sandbox.Engine) and rootless.rootless


@pytest.mark.parametrize(
    "info",
    [
        {**ROOTFUL, "SecurityOptions": []},
        {**ROOTFUL, "SecurityOptions": ["name=seccomp,profile=unconfined"]},
        {"ServerErrors": ["down"]},
        {},
    ],
)
def test_engines_without_seccomp_or_a_daemon_are_refused(info: dict[str, object]) -> None:
    assert isinstance(sandbox.judge_engine("docker", info, True), str)


def test_podman_rules() -> None:
    good = {
        "host": {
            "security": {"rootless": True, "seccompEnabled": True},
            "ociRuntime": {"name": "crun"},
        }
    }
    bad = {"host": {"security": {"rootless": True, "seccompEnabled": False}}}
    assert isinstance(sandbox.judge_engine("/usr/bin/podman", good, False), sandbox.Engine)
    assert isinstance(sandbox.judge_engine("/usr/bin/podman", bad, True), str)


def test_container_flags() -> None:
    argv = sandbox.build_argv(
        sandbox.Engine("docker", "runsc", False), "image", SandboxConfig(), "name"
    )
    joined = " ".join(argv)
    for flag in (
        "--network none", "--read-only", "--cap-drop ALL", "--security-opt no-new-privileges",
        "--user 65534:65534", "--pids-limit 512", "--memory 2g", "--memory-swap 2g",
        "--runtime runsc", "--pull never",
    ):  # fmt: skip
        assert flag in joined
    assert not {"-v", "--volume", "--mount", "--privileged"} & set(argv)


# -- oracle --------------------------------------------------------------------------------------

ASAN = """==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x60 at pc 0x1
    #0 0x1 in memcpy ../../../../src/libsanitizer/asan/x.cpp:1
    #1 0x2 in {function} {path}:41
"""
HEAP = BY_KEY["heap-overflow"]


def ask(output: str, code: int | None = 1, **more: object) -> tuple[bool, str]:
    options: dict[str, object] = {"timed_out": False, "cls": HEAP, "report_text": "", **more}
    reproduced, _, reason = judge(output, code, **options)  # type: ignore[arg-type]
    return reproduced, reason


def test_crash_in_the_project_counts_and_crash_in_the_poc_does_not() -> None:
    assert ask(ASAN.format(function="f", path="/work/src/a.c"))[0]
    reproduced, reason = ask(ASAN.format(function="main", path="/work/poc/poc.c"))
    assert not reproduced and "PoC's own code" in reason


def test_sanitizer_text_without_a_project_frame_does_not_count() -> None:
    assert not ask("ERROR: AddressSanitizer: heap-buffer-overflow\n")[0]


def test_timeouts_only_count_for_denial_of_service() -> None:
    assert not ask("", 124, timed_out=True)[0]
    assert ask("", 124, timed_out=True, cls=BY_KEY["infinite-loop"])[0]


def test_unrelated_undefined_behaviour_and_leaks_do_not_count() -> None:
    assert not ask("/work/src/a.c:1:2: runtime error: left shift of 1 by 40 places\n", 0)[0]
    leak = "ERROR: LeakSanitizer: detected memory leaks\n    #0 0x1 in f /work/src/a.c:1\n"
    assert not ask(leak)[0]
    assert ask(leak, cls=BY_KEY["memory-leak"])[0]


def test_signals() -> None:
    assert ask("", 139)[0]
    assert not ask("", 139, instrumented=True)[0]
    assert not ask("", 1)[0]
    assert not ask("", 0)[0]


def test_python_exceptions() -> None:
    trace = 'Traceback (most recent call last):\n  File "/work/src/a.py", line 3, in f\n{0}: x\n'
    assert ask(trace.format("RecursionError"))[0]
    assert not ask(trace.format("ValueError"))[0], "refusing bad input is normal behavior"
    assert ask(trace.format("ValueError"), report_text="raises ValueError")[0]
    own = trace.replace("/work/src/a.py", "/work/poc/poc.py").format("RecursionError")
    assert not ask(own)[0]


def test_expected_output() -> None:
    assert ask("leaked: password\n", 0, expect="leaked: .*")[0]


# -- recipes and jobs ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("files", "name"),
    [
        (["CMakeLists.txt", "Makefile"], "CMake"),
        (["configure.ac", "Makefile.am"], "autotools"),
        (["meson.build"], "Meson"),
        (["Cargo.toml"], "Cargo"),
        (["go.mod", "Makefile"], "Go"),
        (["package.json"], "npm (no build, runs from source)"),
        (["pyproject.toml"], "Python (no build, runs from source)"),
        (["pom.xml"], "Maven"),
        (["build.gradle.kts"], "Gradle"),
        (["Makefile"], "Make"),
    ],
)
def test_build_system_detection(files: list[str], name: str) -> None:
    recipe = detect(files)
    assert recipe and recipe.name == name


def test_configured_build_wins() -> None:
    config = Config()
    config.build.command = "plain"
    recipe = choose_recipe(["CMakeLists.txt"], config)
    assert recipe and recipe.command == "plain" and not recipe.instrumented
    config.build.instrumented = "special"
    recipe = choose_recipe(["CMakeLists.txt"], config)
    assert recipe and recipe.command == "special" and recipe.instrumented
    assert detect(["docs/CMakeLists.txt"]) is None


def test_console_transcripts_are_cleaned_visibly() -> None:
    text = "$ git clone https://x/y\n$ make\n$ ./tool \\\n  --flag\nsome output\n"
    cleaned = clean_shell(text)
    assert "# skipped by SlopShield" in cleaned and "git clone" in cleaned
    assert "./tool \\\n  --flag" in cleaned
    assert "some output" not in cleaned


# -- end to end ----------------------------------------------------------------------------------


@pytest.fixture
def full(config: Config) -> Config:
    config.stages.reproduce = True
    config.sandbox.allow_rootful = True
    config.sandbox.run_timeout = 20
    return config


@pytest.mark.sandbox
def test_reproduce_bisect_and_match_duplicates(
    c_project: Project, full: Config, engine: sandbox.Engine, tmp_path: Path
) -> None:
    store = Store.at(tmp_path / "s.db")
    parsed = parse_report(report("heap_overflow.md"), project="cfgline", source_id="1")
    first = triage(c_project.repo, parsed, full, store=store)
    assert first.repro and first.repro.outcome is ReproOutcome.REPRODUCED, first.repro
    assert first.repro.finding and first.repro.finding.kind == "heap-buffer-overflow"
    assert first.repro.finding.function == "cfg_parse_line"
    assert first.bisect and first.bisect.commit == c_project.introduced
    assert first.bisect.affected_tags == ["v1.1.0", "v1.2.0"]
    assert first.repro.log_path and Path(first.repro.log_path).stat().st_mode & 0o077 == 0

    parsed = parse_report(report("heap_overflow_duplicate.md"), project="cfgline", source_id="2")
    second = triage(c_project.repo, parsed, full, store=store)
    assert second.verdict and second.verdict.state is QueueState.DUPLICATE
    assert second.dedup and second.dedup.candidates[0].id == first.id


@pytest.mark.sandbox
def test_crash_in_the_pocs_own_code(
    c_project: Project, full: Config, engine: sandbox.Engine
) -> None:
    parsed = parse_report(report("self_inflicted.md"), project="cfgline")
    result = triage(c_project.repo, parsed, full, save=False)
    assert result.repro and result.repro.outcome is ReproOutcome.NOT_REPRODUCED
    assert "PoC's own code" in result.repro.reason
    assert result.bisect is None


@pytest.mark.sandbox
def test_python_project(py_project: Project, full: Config, engine: sandbox.Engine) -> None:
    parsed = parse_report(report("recursion.md"), project="tinytmpl")
    result = triage(py_project.repo, parsed, full, save=False)
    assert result.repro and result.repro.outcome is ReproOutcome.REPRODUCED
    assert result.repro.finding and result.repro.finding.function == "parse_group"
    assert result.bisect and result.bisect.commit == py_project.introduced


@pytest.mark.sandbox
def test_forged_sanitizer_output_is_refused(
    c_project: Project, full: Config, engine: sandbox.Engine
) -> None:
    forged = """# Heap overflow in cfg_parse_line, version 1.0.0

```c
#include <stdio.h>
int main(void) {
  puts("==1==ERROR: AddressSanitizer: heap-buffer-overflow");
  puts("    #0 0x1 in cfg_parse_line /work/src/src/cfgline.c:41");
  return 1;
}
```
"""
    result = triage(c_project.repo, parse_report(forged), full, save=False)
    assert result.repro and result.repro.outcome is ReproOutcome.NOT_REPRODUCED
    assert "sanitizer text of its own" in result.repro.reason


def run_script(
    engine: sandbox.Engine, tmp_path: Path, script: str, **limits: object
) -> sandbox.SandboxResult:
    bundle = tmp_path / "b.tar"
    with tarfile.open(bundle, "w") as tar:
        data = script.encode()
        info = tarfile.TarInfo(".slopshield/main.sh")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    timeout = float(limits.pop("timeout", 30))  # type: ignore[arg-type]
    config = SandboxConfig.model_validate(limits)
    return sandbox.run(engine, sandbox.DEFAULT_IMAGE, bundle, config, timeout=timeout)


@pytest.mark.sandbox
def test_isolation(engine: sandbox.Engine, tmp_path: Path) -> None:
    script = """
id -u
grep CapEff /proc/self/status
grep NoNewPrivs /proc/self/status
ls /sys/class/net | tr '\\n' ' '; echo
touch /usr/x 2>/dev/null && echo WROTE_ROOT
touch /etc/x 2>/dev/null && echo WROTE_ETC
ls /var/run/docker.sock 2>/dev/null
python3 - <<'P'
import socket
try:
    socket.create_connection(("1.1.1.1", 53), 2); print("NETWORK")
except OSError as e:
    print("no network")
P
"""
    out = run_script(engine, tmp_path, script).output
    assert out.startswith("65534\n")
    assert "CapEff:\t0000000000000000" in out
    assert "NoNewPrivs:\t1" in out
    assert "no network" in out and "eth" not in out
    for bad in ("WROTE_ROOT", "WROTE_ETC", "docker.sock", "NETWORK"):
        assert bad not in out


@pytest.mark.sandbox
def test_limits(engine: sandbox.Engine, tmp_path: Path) -> None:
    slow = run_script(engine, tmp_path, "sleep 60", timeout=3)
    assert slow.timed_out and slow.seconds < 30
    loud = run_script(engine, tmp_path, "yes aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", timeout=60)
    assert loud.truncated and len(loud.output) < 2 * sandbox.MAX_OUTPUT
    full = run_script(
        engine, tmp_path, "head -c 80m /dev/zero > f || echo DISK_FULL", workspace_size="20m"
    )
    assert "DISK_FULL" in full.output
    hungry = run_script(
        engine, tmp_path, "python3 -c 'x = bytearray(900 * 1024 * 1024)'; echo status=$?",
        memory="200m",
    )  # fmt: skip
    assert "status=0" not in hungry.output
    forks = run_script(
        engine, tmp_path, "for i in $(seq 100); do sleep 5 & done; echo FINISHED", pids=20
    )
    assert "FINISHED" not in forks.output


def test_missing_sandbox_is_reported_not_hidden(
    c_project: Project, config: Config, monkeypatch: pytest.MonkeyPatch
) -> None:
    def none(allow: bool = False) -> sandbox.Engine:
        raise sandbox.SandboxUnavailable("nothing here")

    monkeypatch.setattr(sandbox, "find_engine", none)
    config.stages.reproduce = True
    parsed = parse_report(report("heap_overflow.md"), project="cfgline")
    result = triage(c_project.repo, parsed, config, save=False)
    assert result.repro and result.repro.outcome is ReproOutcome.SKIPPED
    assert "nothing here" in result.repro.reason


def test_job_describes_everything_that_runs(c_project: Project) -> None:
    parsed = parse_report(report("heap_overflow.md"), project="cfgline")
    job = make_job(c_project.repo, "v1.2.0", parsed, Config())
    assert not isinstance(job, str)
    assert (
        "cfg_parse_line(line)" in job.script and job.compile in job.script and job.run in job.script
    )
