# Decisions

One line per non-obvious choice: the decision, why, and how to change it. Newest at the bottom.

## External APIs (checked against the current official docs)

- **GitHub repository security advisories** — REST, used for read and for the comments.
  `GET/POST /repos/{owner}/{repo}/security-advisories`, `GET/PATCH …/{ghsa_id}`,
  `GET/POST/PATCH …/{ghsa_id}/comments`, `POST …/{ghsa_id}/forks`. The comments API is in public
  preview (announced 2026-10-02). Docs:
  <https://docs.github.com/en/rest/security-advisories/repository-advisories> and
  <https://github.blog/changelog/2026-10-02-repository-security-advisory-comments-api-in-public-preview>.
  The comment endpoints have no delete, so SlopShield edits one marked comment in place instead of
  posting a new one each time. The advisory comment is visible to the reporter, which is why posting
  is off by default and documented as such.
- **GitHub App auth** — short-lived RS256 JWT, then an installation token scoped to the one
  repository (`POST /app/installations/{id}/access_tokens` with `repositories: [name]`). Installation
  tokens last one hour; SlopShield caches them for 45 minutes. GitHub began rolling out a longer
  `ghs_…` token format on 2026-04-27, so nothing assumes a 40-character token. API version header
  pinned to `2022-11-28`.
- **GitHub webhooks** — `X-Hub-Signature-256` (HMAC-SHA256), `X-GitHub-Delivery` for idempotency.
  Events used: `repository_advisory` (action `reported`), `issues`, `pull_request`, `issue_comment`.
  Payloads are capped at 25 MB, which the server enforces. Docs:
  <https://docs.github.com/en/webhooks/webhook-events-and-payloads>.
- **OSV.dev** — `POST https://api.osv.dev/v1/query` with `{package: {ecosystem, name}}`, paginated by
  `next_page_token`. Only the package name is sent, never report content. Off by default. Docs:
  <https://google.github.io/osv.dev/post-v1-query/>.
- **CVSS v4.0** — the `cvss` library by Red Hat Product Security implements v4.0 (`CVSS4`), so scoring
  is delegated to it rather than re-implemented. <https://github.com/RedHatProductSecurity/cvss>,
  spec at <https://www.first.org/cvss/v4.0/specification-document>.
- **Anthropic Messages API** — structured output via `output_config.format`
  (`{type: "json_schema", schema: …}`), header `anthropic-version: 2026-10-21`, confirmed against the
  installed SDK. Docs: <https://platform.claude.com/docs/en/build-with-claude/structured-outputs>.
- **OpenAI-compatible** (OpenAI, Ollama, vLLM) — Chat Completions with
  `response_format: {type: "json_schema", json_schema: {name, strict: true, schema}}`. Ollama serves
  this shape at `/v1`. Docs: <https://developers.openai.com/api/docs/guides/structured-outputs> and
  <https://docs.ollama.com/openai>.
- **Vouch** (optional reporter trust) — reads a `VOUCHED.td` file; format from
  <https://github.com/mitchellh/vouch>. SlopShield only reads it, as one signal among several.

## Design decisions

- **Repository content is read from git objects, never a working-tree checkout.** A hostile commit
  can carry symlinks, hooks, filters and `.gitattributes`; `git archive`/`cat-file` never act on
  them. The bisect clone uses `--no-checkout` for the same reason.
- **The config always comes from the default branch, never from a PR or a report's commit.** Otherwise
  a contributor could change the build recipe, turn on a cloud LLM, or change the posting rules in the
  same PR being triaged. `GitRepo.default_branch` is set explicitly in the Action, where `HEAD` is the
  contributor's merge commit.
- **Every stage works with `LLM = none`** and degrades to regex/heuristics. The LLM only ever adds
  structured, schema-validated extras, and extracted names are dropped unless they occur verbatim in
  the report, so a model cannot invent a function and have it believed. Claims still go through static
  verification regardless of their source.
- **Cloud LLMs are refused unless `llm.allow_cloud: true`,** and `SLOPSHIELD_FORBID_CLOUD_LLM=1` blocks
  them outright for an installation. A "local" endpoint whose host does not resolve to a private or
  loopback address is treated as cloud.
- **The reproduction oracle distrusts its own input.** A sanitizer report counts only when a stack
  frame lands in the project's source (not the PoC, not a system library); a PoC whose own text
  contains sanitizer strings is refused; the exact script is always shown in the card. Determined
  forgery is still possible, which the card and SECURITY-MODEL.md state plainly.
- **Dashboard default role is `admin`.** Seeing an embargoed advisory should need as much access as
  seeing it on GitHub. `write` is offered but documented as broader than GitHub's advisory access.
- **SQLite by default**, PostgreSQL via `SLOPSHIELD_DATABASE_URL`. Single-maintainer self-host is the
  common case; `next_job` uses `FOR UPDATE SKIP LOCKED`, which is a harmless no-op on SQLite's single
  writer and real on PostgreSQL.
- **Priority is a transparent weighted average**; every signal, weight and value is in the card. No
  "AI says slop" label, and no output ever calls a person a spammer or cheater — only observable facts
  (e.g. "No short summary paragraph at the top").
- **Severity and novelty signals are scaled by the evidence ratio,** so a scary CVSS draft on a report
  whose claims don't hold cannot push it up the queue.

- **Facts against a report are questions, not verdicts.** A report whose names are all real can still
  be wrong, and the usual reason is visible in the code: a size check, a constant, a comment. The code
  check (`codecheck.py`) reports it with its location and asks the reporter about it. It never moves a
  report to "Invalid claims", because a wrong size check is also how many real bugs look. A copy with
  no explanation silences the check for that function, a check for a minimum length doesn't count, and
  a reproduced crash overrules everything.
- **A report without a proof of concept can't reach the top.** Real names alone used to give about 90.
  "No proof" now counts as weak evidence instead of being left out of the average.
- **`cryptography<49` on Intel Macs only.** Later releases have no ready-made package for them, and
  building it needs Rust. Intel Macs therefore stop getting its updates; use Linux for production.

## Environment decisions made while building

- The build sandbox needs a container engine with gVisor, or rootless Docker/Podman, or (only with
  `sandbox.allow_rootful: true`) a root daemon with seccomp. The engine is auto-detected and the
  weakest acceptable option is reported in every card ("Sandbox: …").
- The `htmx` library (2.0.11, 0BSD) is vendored at `slopshield/server/static/htmx.min.js` so the
  dashboard pulls nothing from a CDN and the CSP can stay `script-src 'self'`.
- The sandbox image is Debian trixie with common C/Python toolchains
  (`slopshield/sandbox.Dockerfile`); projects needing more set `build.image` to their own image.

## Benchmark safety boundary (important)

- **The benchmark never builds or runs an exploit against real-world software.** The plan asked for a
  "reproduction success rate on real CVEs with PoCs"; writing working crash PoCs for real deployed
  software (curl and others) is exactly the artifact SlopShield exists to help a maintainer handle
  privately with the reporter's own PoC, and is not something this repository should ship or a CI job
  should run in public. So reproduction and bisect are measured only against the project's own
  deliberately-vulnerable fixtures (`tests/fixtures/`), clearly labelled as synthetic.
- For **real curl** the benchmark measures only things that need no exploit: static claim
  verification against the real source, detection of hallucinated names in the titles of the AI-slop
  reports curl listed publicly, affected-version-range arithmetic from the public "Introduced-in"
  commit, and related-advisory retrieval. Ground truth is curl's own source and advisories, not our
  judgement. See `bench/README.md`.
- **Rejected reports are restated, not copied.** `bench/data/public_reports.json` holds the link, the
  outcome and our own short wording with the same names and claims. Report text belongs to its author,
  and exploit code is left out.
- To widen the real-CVE reproduction coverage, a maintainer can add their own fixtures under
  `tests/fixtures/` with a known introducing commit; the end-to-end test and the benchmark pick them
  up. We do not accept real-software exploit PoCs into this repository.
