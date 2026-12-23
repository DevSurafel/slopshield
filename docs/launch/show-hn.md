# Show HN draft

Nothing here is posted for you. Review, make it yours, and post when you choose. Re-run
`python -m bench.run` and update the numbers if they have moved before you post.

---

**Title:**

Show HN: SlopShield – verify AI-era bug reports before you read them

**URL:** https://github.com/DevSurafel/slopshield

**Text:**

Maintainers aren't drowning in obvious junk anymore — they're drowning in plausible reports. curl's
Daniel Stenberg wrote that the pure slop is "practically gone" and the problem is now high volume,
high quality: more than one security report a day, 4–5x the 2024 rate, almost all AI-assisted, each
hundreds of lines, and you can't tell if it's real without doing the work.

Tools like Vouch and GitHub's PR limits decide *who* can contribute. SlopShield tries to do the
expensive part instead: for an incoming report or PR it checks the claims against the actual code
(does this function/file/line even exist, with tree-sitter), looks for duplicates, reproduces the PoC
in a locked-down sandbox (no network, read-only, dropped caps, gVisor when available), bisects to the
introducing commit, and drafts the CVSS and the paperwork — then gives you one Triage Card. It's
self-hostable, private by default, and every stage works with no LLM at all (an LLM, if you turn one
on, only adds structured extras and is never trusted as a source of fact).

A few things I decided deliberately:

- It never closes/rejects/comments publicly unless you configure it to, and it never labels a person
  a spammer — only observable facts like "no summary paragraph at the top".
- The reproduction oracle distrusts its own input: a crash only counts if it lands in the project's
  code, a PoC that prints fake sanitizer output is refused, and the card always shows the exact script
  that ran. It's "worth a look," not proof — I'd rather be honest about that than oversell it.
- The benchmark does not build or run working exploits against real software. Reproduction is measured
  on deliberately-vulnerable fixtures; against real curl it only does static checks and version
  arithmetic. Numbers (regenerate with `python -m bench.run`): claim verification P/R 1.000/1.000 on
  420 constructed claims; 0 of 177 genuine curl advisories wrongly doubted; of 16 public reports curl
  rejected (restated), none reaches the top, and for 10 it names a concrete fact against the report
  (on the 8 I held out, the first run managed 1, so treat that number with care); first-affected-release from the public introducing commit correct on 118/124
  real curl CVEs; related-advisory retrieval 20/23 in top-3; reproduction+bisect 3/3 and 2/2 on the
  fixtures. And of the function/file names in the AI-slop report titles curl listed publicly, 2/11 are
  pure hallucinations — the other 9 are real code cited toward a wrong conclusion, which is the harder
  case and the reason static checks aren't enough on their own.

It's 0.1 and alpha. I'd love to hear where it gets things wrong — especially real reports it
misjudges — and whether the sandbox threat model holds up to scrutiny. CLI, GitHub App, Action and a
maintainer-only dashboard are all there.
