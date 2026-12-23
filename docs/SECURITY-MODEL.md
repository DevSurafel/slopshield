# The sandbox threat model

A proof of concept attached to a vulnerability report is **untrusted code written by someone you do
not know**. SlopShield builds and runs it to see whether the reported bug is real. This document says
what that sandbox protects, what it does not, and how to make it stronger.

## What runs where

- **Nothing untrusted runs on the host.** Report parsing, claim verification, duplicate detection,
  severity and the card are pure analysis of text and of git objects. The project's source is read
  from git objects (`git archive`, `git cat-file`), never checked out, so symlinks, hooks, filters and
  `.gitattributes` in a hostile commit do nothing.
- **Only the build and the PoC run, and only inside a container.** The project tree and the PoC are
  streamed into the container as a tar on stdin and unpacked into an in-memory `tmpfs`. No host
  directory is ever mounted.

## The container

Each run is a fresh, throwaway container (`slopshield/sandbox.py`):

- `--network none` — no network at all.
- `--read-only` root filesystem; the only writable space is a size-limited `tmpfs` at `/work` and a
  small `/tmp`. The workspace size, memory, CPU and PID limits are configurable.
- `--cap-drop ALL`, `--security-opt no-new-privileges`, non-root user `65534:65534`.
- Default seccomp profile (required; a daemon without it is refused).
- Memory, CPU, PID and output limits, a wall-clock timeout on the build and a shorter one on the PoC,
  core dumps disabled, a capped number of open files.
- `--pull never`, so a hostile `build.image` value cannot make the engine fetch anything.

## The isolation boundary, strongest first

1. **gVisor (`runsc`)** — a user-space kernel. This is the recommended setup and is preferred
   automatically when present.
2. **Rootless Docker or Podman** — the container runs as an unprivileged host user.
3. **A root Docker daemon with seccomp** — accepted only with `sandbox.allow_rootful: true` (or
   `SLOPSHIELD_ALLOW_ROOTFUL=1`). A container escape here is an escape to root on the host, so use
   this only on a throwaway machine or a single-use CI runner.

Every card names the engine that was used ("Sandbox: …"), so a reader always knows which of these was
in force.

## What this does **not** protect against

- **It is not a substitute for reading the PoC.** A kernel or container-runtime escape would defeat
  the sandbox. Run SlopShield on a machine you are willing to treat as compromised — your own
  workstation or a single-use CI runner — never on a shared multi-tenant service. Use gVisor if you
  can.
- **The reproduction oracle can be fooled.** SlopShield decides a bug reproduced from sanitizer output
  and crash signals. It already refuses a result whose crash is in the PoC's own code or in a system
  library, and refuses a PoC whose text contains sanitizer strings, but a determined author could
  still craft output that reaches a project frame. **This is why the card always shows the exact
  script that ran** — treat a `reproduced` verdict as "worth a look", not proof, and read the script.
- **A malicious PoC can waste resources** up to the configured limits (fork until the PID cap, fill
  the tmpfs, burn CPU until the timeout). The limits bound this; they do not remove it.
- **Only the maintainer's own machine or CI runner.** SlopShield never sends a PoC to a shared or
  hosted execution service.

## Turning it off

Set `stages.reproduce: false` in `slopshield.yml` to skip building and running PoCs entirely. The
static stages (claim verification, duplicate detection, severity draft) still run and still catch the
most common slop: references to code that does not exist.

## Reporting a vulnerability in SlopShield itself

See [`SECURITY.md`](../SECURITY.md).
