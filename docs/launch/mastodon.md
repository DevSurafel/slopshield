# Mastodon draft

For you to post as yourself. Not posted for you. (A thread; each part is under 500 characters.)

---

**1/4**
The obvious AI bug-report slop is fading. What's left is worse: detailed, plausible reports that are
wrong in ways you only find after an hour of checking. curl gets 1+ security report a day now, mostly
AI-assisted.

I built SlopShield to do that checking for you. 🧵

**2/4**
It reads an incoming report or PR and, before you spend time on it:
- checks every claim against the real code (does this function even exist?)
- reproduces the PoC in a locked-down sandbox
- bisects to the introducing commit
- drafts the CVSS + advisory

One card, ~60 seconds to act on.

**3/4**
Principles I kept: it never labels a person, only observable facts. It's private and self-hostable.
Every stage works with no LLM at all. And a "reproduced" verdict always shows the exact script that
ran — it's "worth a look," not proof. The benchmark never runs exploits against real software.

**4/4**
Open source (Apache-2.0), CLI + GitHub App + Action + dashboard. It's 0.1 — I want to hear where it's
wrong, especially real reports it misjudges.

https://github.com/DevSurafel/slopshield

#OpenSource #infosec #curl
