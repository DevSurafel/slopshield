<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/hero-dark.png">
  <img src="docs/images/hero-light.png" width="100%" alt="SlopShield: verify before you read. A report says nothing checks the size before a strcpy in lib/ws.c. SlopShield shows that line 1283 checks it, and asks which input still gets past.">
</picture>

<p align="center">
  <a href="https://github.com/DevSurafel/slopshield/actions/workflows/ci.yml"><img src="https://github.com/DevSurafel/slopshield/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-0b6b57" alt="License: Apache-2.0"></a>
  <img src="https://img.shields.io/badge/python-3.12%2B-0b6b57" alt="Python 3.12 or newer">
  <img src="https://img.shields.io/badge/status-alpha-b7791f" alt="Status: alpha">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#measured-results">Results</a> ·
  <a href="#limitations">Limitations</a> ·
  <a href="docs/TRY-IT.md">Step-by-step guide</a>
</p>

# SlopShield

**Automated triage for security bug reports and pull requests.** SlopShield checks what a report says
against the actual code, reproduces the crash in a sandbox, finds the commit that caused it, and gives
the maintainer one page with the evidence.

- **It checks the claims, not the person.** It never guesses who used AI and never labels anyone.
- **It works without an LLM.** A cloud model is used only if you turn one on.
- **You decide.** It never closes, rejects or posts anything unless you configure it to.

![The dashboard: a report whose bug isn't there scores 30 and shows the size check that prevents it; a real one scores 95, with the reproduced crash and the commit that introduced it](docs/demo.gif)

*Real output on demo data. The first report is a restated public one that curl rejected; the second is
about `cfgline`, our deliberately vulnerable toy project.*

## Why

Obvious junk is no longer the main problem. curl's maintainer Daniel Stenberg writes that since spring
2026 slop reports are ["practically gone"](https://daniel.haxx.se/blog/2026/10/22/ignore-the-slop/),
and the hard part is now the volume. In May, curl was getting
[more than one security report a day](https://daniel.haxx.se/blog/2026/05/26/the-pressure/), four to
five times the 2024 rate. In April, only about
[15–16% were confirmed as vulnerabilities](https://daniel.haxx.se/blog/2026/04/22/high-quality-chaos/).
Somebody has to read all of them to find out which.

[Vouch](https://github.com/mitchellh/vouch) and GitHub's own limits decide **who** may contribute.
SlopShield checks **what is true**.

## Quick start

You need Python 3.12 or newer, git, and Docker or Podman if you want to run proofs of concept.

```sh
python3 -m venv slopshield-env && source slopshield-env/bin/activate
pip install git+https://github.com/DevSurafel/slopshield
slopshield sandbox build               # build the sandbox image (Docker/Podman; --mirror if it's slow)
slopshield triage report.md --repo https://github.com/you/yourproject
```

SlopShield is **not on PyPI**. If you find a package with this name there, it isn't ours.

New here? [docs/TRY-IT.md](docs/TRY-IT.md) goes from two practice reports to a real project, step by
step.

`report.md` can be anything — a HackerOne copy-paste, an email, a mailing-list post, a GitHub advisory
JSON. That is the point of the CLI: projects like curl that do not take reports through GitHub can
still use SlopShield. Add `--drafts` for the reply/test/patch/advisory drafts, `--json` for the full
structured result, `--no-repro` to skip the sandbox.

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/how-it-works-dark.png">
  <img src="docs/images/how-it-works-light.png" width="100%" alt="Five steps with the results of a real run on the toy project: read, 6 claims; check, 6 of 6 found; reproduce, crash in cfg_parse_line(); trace, v1.1.0 to v1.2.0; hand over, 95 out of 100.">
</picture>

When every name in a report is real but the bug isn't there, SlopShield shows what a maintainer would
point out: a size check before the copy, a copy of fixed text, a proof of concept that never calls the
project. Those become questions for the reporter, never a rejection, and a reproduced crash overrules
them.

<details>
<summary><b>All eight stages</b></summary>

Every stage works without an LLM. If you configure one, it only adds structured extras, and any name it
extracts is dropped unless it appears word for word in the report.

1. **Intake & normalize** — parse the report; pull out the claimed class (CWE), files, functions, line
   numbers, versions, commits and PoC; write a neutral ≤120-word summary and a list of every factual
   claim. It notes, as an observable fact, whether the report opens with a short human-written
   paragraph (Stenberg's request) — it never accuses anyone of using AI.
2. **Claim verification** (static, no code run) — for every claim, check against the referenced commit
   whether the file, symbol, line, quoted snippet, version and options actually exist. Symbols are
   found with tree-sitter (C, C++, Python, JS/TS, Go, Rust, Java). This alone catches hallucinated
   functions. Then it reads the code around the named place (C and C++) for facts that speak against
   the report: a size check before the copy, a copy of fixed text, a comment explaining why it fits, a
   PoC that carries its own copy of the function or never calls the project, or a crash log from the
   reporter's own program. These become questions, never a rejection, and a reproduced crash
   overrules them.
3. **Duplicate & known-issue detection** — compare against earlier reports, the repo's advisories and
   issues, and optionally OSV.dev, using local embeddings plus structural matching (same
   file/function/CWE), and — once a bug is reproduced — the crash site and introducing commit.
   Near-duplicates are clustered so you handle a group once.
4. **Reproduction in a sandbox** — build the project at the claimed commit and run the PoC under
   AddressSanitizer/UBSan, with **no network, a read-only root, dropped capabilities, memory/CPU/PID
   limits and gVisor when available**. A crash counts only if it lands in the project's own code. See
   [the threat model](docs/SECURITY-MODEL.md).
5. **Bisect** — `git bisect run` with the reproduction to find the introducing commit and the affected
   release range, without ever checking a revision out on the host.
6. **Severity draft** — a CVSS v4.0 vector and score with a reason per metric, always a draft.
7. **Drafts** (off by default) — reply to the reporter, regression test, an *unreviewed* patch
   suggestion, and an advisory skeleton.
8. **Verdict & priority** — a transparent weighted score; every signal, weight and value is shown. No
   black-box "slop" label.

</details>

<details>
<summary><b>A full triage card</b></summary>

A real card from the test fixture `cfgline` (a deliberately-vulnerable toy project), lightly trimmed:

> ## Triage: Heap buffer overflow in `cfg_parse_line()` with long names
> **Priority 95/100 · Ready for human**
>
> > Reproduced: heap-buffer-overflow (AddressSanitizer) in `cfg_parse_line()`; introduced in
> > `536e76f7a4`, first released in v1.1.0
>
> **Claims** — checked against `v1.2.0`
>
> | Claim | Status | Evidence |
> |---|---|---|
> | Version 1.2.0 exists | ✅ verified | `tag v1.2.0` |
> | `cfg_parse_line` exists in src/cfgline.c | ✅ verified | `src/cfgline.c:24 (function)` |
> | The code quoted as “memcpy(entry->name, line, length);” is in the project | ✅ verified | `src/cfgline.c:41 (100% similar)` |
> | Constant CFG_NAME_MAX exists | ✅ verified | `src/cfgline.c:7` |
>
> **Reproduction** — reproduced: observed heap-buffer-overflow, which fits the claimed class.
> Sandbox: docker, root daemon, no gVisor, seccomp. *(the card shows the exact script that ran and trimmed ASan output)*
>
> **Bisect** — introduced by `536e76f7a432` “Simplify cfg_parse_line”; releases affected v1.1.0 to
> v1.2.0; confidence high, 5 revisions tested.
>
> **Severity (draft for the maintainer)** — CVSS v4.0 **7.0 (High)**
> `CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:P/VC:L/VI:H/VA:H/SC:N/SI:N/SA:N` · CWE-122, with a one-line reason
> per metric.
>
> *How the priority was calculated* and *Drafts* (reply, regression test, patch, advisory) are
> collapsed sections. Footer: SlopShield version, which models were used, and the time taken.

</details>

## Measured results

From [`bench/RESULTS.md`](bench/RESULTS.md), regenerated by `python -m bench.run`. Ground truth is
curl's own source and public advisories, or construction — never our opinion.

| What | Result |
|---|---|
| Claim verification (precision / recall / F1) on 420 constructed claims against real curl | **1.000 / 1.000 / 1.000** |
| Public reports that curl rejected, restated: kept out of "Ready for human" | **16 of 16** |
| …with a specific fact in the code or PoC against the report | **10 of 16**; on the 8 held-out ones the first run found 1 |
| Genuine curl advisories wrongly doubted (false alarms) | **0 of 177**, after fixing 16 found this way |
| Function/file names in real AI-slop report **titles** not present in current curl | **2 of 11** (the other 9 are real code cited toward a wrong conclusion) |
| First affected release computed correctly from the public "Introduced-in" commit, real curl CVEs | **118 of 124 (95.2%)** |
| A true relative in the top 3 for related real curl advisory families (precision@3 proxy) | **20 of 23 (87%)** |
| Reproduction verdict correct / bisect finds the exact introducing commit, on the fixtures | **3 of 3 / 2 of 2** |

**On honesty:** the benchmark never builds or runs a working exploit against real-world software.
Reproduction and bisect are measured on the project's own deliberately-vulnerable fixtures;
everything involving real curl is static analysis or version arithmetic. The reasoning is in
[docs/DECISIONS.md](docs/DECISIONS.md) and [bench/README.md](bench/README.md).

## Three ways to run it

- **CLI** — any intake channel, nothing to install server-side. `slopshield triage …`.
- **GitHub App** — reacts to privately-reported advisories, `security`-labelled issues and pull
  requests; posts the card to a maintainer-only dashboard (and, only if you turn it on, to the
  advisory/issue). Self-hosted: [docs/DEPLOY.md](docs/DEPLOY.md).
- **GitHub Action** — runs the same pipeline in your own CI, output as a job summary and artifact. It
  refuses to triage private advisories on a public repo, where artifacts would be world-readable.

## Privacy

- **Local by default**: local embeddings, an optional local LLM via any OpenAI-compatible endpoint
  (Ollama, vLLM), nothing leaving your infrastructure. No telemetry.
- **Cloud LLMs (Anthropic, OpenAI) are opt-in per repo**, refused unless `llm.allow_cloud: true`, and
  logged when used. An installation can forbid them entirely.
- **The human decides.** SlopShield never closes, rejects, publishes or comments publicly without
  explicit configuration. The default output is a private card.

## Configuration

A `slopshield.yml` in the repo's default branch controls everything (never read from a PR or a
report's commit, so a contributor cannot change the build or turn on a cloud LLM in the same change).
See [`slopshield.example.yml`](slopshield.example.yml). Everything sensitive is off by default.

## How it compares

| | decides **who** contributes | checks **what is true** | reproduces | drafts the paperwork |
|---|:--:|:--:|:--:|:--:|
| GitHub PR/issue limits | ✓ | | | |
| Vouch / trust lists | ✓ | | | |
| SlopShield | (reads Vouch) | ✓ | ✓ | ✓ |

SlopShield is **complementary**: keep using GitHub's limits and Vouch to decide who gets in; let
SlopShield do the verification work on what arrives.

## Limitations

- **It can't tell that a bug is absent.** The code checks cover common copy mistakes in C and C++.
  Reports about logic errors, double frees or races with real names and no PoC still need a person;
  they get "Needs info" and a middle score.
- **A size check can itself be wrong**, which is how many real bugs look. The card says "ask", not
  "reject", and you should read it that way.
- The rejected reports in the benchmark are few, all from curl, and restated by us. No maintainer has
  used SlopShield on live reports yet.
- The reproduction oracle can in principle be fooled by a PoC crafted to fake a crash in project code;
  it refuses the obvious cases and **always shows the exact script**, so treat `reproduced` as "worth a
  look", not proof. Read [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md).
- Bisect is only as good as the reproduction; it marks its own confidence and flags skipped builds.
- Static verification understands the languages tree-sitter is wired up for (C, C++, Python, JS/TS,
  Go, Rust, Java); other languages still get everything except symbol-level checks.
- The advisory **comments** API is in public preview; if it is unavailable the card goes to the
  dashboard only.
- CVSS and the drafts are starting points for a human, never final.
- Not published to PyPI. Install it from this repository.

## Roadmap

Email/mailing-list intake watcher · fuzzing-assisted reproduction · an opt-in cross-project duplicate
network (hashed signatures only) so a report sprayed to many projects is spotted once · GitLab and
Codeberg/Forgejo · a hosted option for companies, with the open-source core staying free.

## Contributing & security

[CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) ·
[SECURITY.md](SECURITY.md).

## Acknowledgements

The problem, and much of the specific shape of it, comes from Daniel Stenberg's writing on curl's
experience. SlopShield is not affiliated with curl; curl is used here only as public test data.

## License & author

[Apache-2.0](LICENSE). By **Surafel Diriba** — [@DevSurafel](https://github.com/DevSurafel) ·
<https://devsurafel.github.io>.
