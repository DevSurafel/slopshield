# Benchmark

`python -m bench.run` measures SlopShield and writes [`RESULTS.md`](RESULTS.md). Every number in that
file is produced by this command; none is written by hand.

```sh
pip install -e ".[embeddings,dev]"     # embeddings is optional; the hashing embedder is the fallback
slopshield sandbox build --allow-rootful
python -m bench.run                    # full run (clones curl once into bench/.cache)
python -m bench.run --quick            # fixtures only, no curl clone, no network
```

## What each metric means, and why it is honest

- **Claim verification (precision / recall).** The labelled set is built by construction, so the
  ground truth is not a matter of opinion. TRUE claims are functions, files and line numbers read
  straight out of the real curl tree. FALSE claims are those same facts mutated: a renamed function
  (`foo` → `foo_ex`), an invented file (`src/foo.c`), a line shifted far out of range, and — the slop
  pattern that matters most — a real function pinned to a real file it is not defined in. We then
  measure how often SlopShield's verdict matches the known-correct label.

- **Hallucinated names in real AI-slop reports.** curl's maintainer listed the AI-slop reports he
  received in ["Death by a thousand slops"](https://daniel.haxx.se/blog/2025/07/14/). We store only
  the links, the public titles, and the function/file names that appear in those titles
  (`data/slop_reports.json`) — never the report bodies. For each name, the label is whatever the real
  curl tree says at run time. The result is descriptive: how many of those names are not in curl at
  all (hallucinated) versus how many are real code cited on the way to a wrong conclusion.

- **Real reports that curl rejected.** Sixteen public reports from the maintainer's
  [list](https://gist.github.com/bagder/07f7581f6e3d78ef37dfbfc81fd1d1cd), restated in our own words
  with the same names and claims (`data/public_reports.json`). Eight were used while writing the code
  checks. The other eight were read only after the checks were committed, and the first result on them
  is recorded in the data file: a fact found in 1 of 8, and 1 of 8 marked "Ready for human". The checks
  were then improved with those eight in view, so today's number on them is **not** an independent
  result. A new independent result needs new reports.

- **False alarms on genuine advisories.** curl's own published advisories go through the same checks.
  What they say is true, so every doubt is our mistake. The first run doubted 16 of 177, for example
  because it took the word "would" for a function name. Those were fixed, so this set now guards
  against regressions. Advisories name less code than raw reports do, so expect more false alarms on
  real reports than on these.

- **Affected-version range.** For each real curl advisory (`data/curl_cves.json`, minimal public
  fields only), we take the public "Introduced-in" commit and compute the first affected release, then
  compare it to the range the advisory states. This exercises the same version logic the bisect stage
  uses, against real history, with no code execution.

- **Related-advisory retrieval (duplicate detection).** Ground truth is curl advisories that share an
  introducing commit and a CWE — genuinely the same bug family. We measure how often the real relative
  is in SlopShield's top 3.

- **Reproduction and bisect.** Run against the project's own deliberately-vulnerable fixtures
  (`tests/fixtures/`) only. We check that the reproduce/not-reproduced verdict is right and that bisect
  finds the exact introducing commit.

## The one thing this benchmark will not do

It never builds or runs a working exploit against real-world software. Reproduction is measured on
synthetic fixtures; everything involving real curl is static. The reasoning is in
[`../docs/DECISIONS.md`](../docs/DECISIONS.md). To extend reproduction coverage, add your own fixture
with a known introducing commit under `tests/fixtures/` — not a real-software exploit.

## Data provenance

- `data/curl_cves.json` — id, title, introducing commit, first affected version, CWE and area,
  extracted from curl's public advisories at <https://curl.se/docs/security.html>.
- `data/public_reports.json` — links, titles, outcomes and restated claims of rejected reports.
- `data/slop_reports.json` — links, titles and title tokens from the blog post above.
