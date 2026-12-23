# LinkedIn draft

A draft for you to post as yourself. Not posted for you.

---

Open-source maintainers have a new problem, and it's subtler than the last one.

The wave of obvious AI "slop" bug reports is receding. What's left is harder: reports that are
well-written, detailed, plausible — and often wrong in ways you only discover after an hour of
checking. curl now gets more than one security report a day, several times its 2024 rate, almost all
AI-assisted. Verifying each one, judging severity, reproducing it, tracing when the bug was
introduced, writing the advisory — that's the real cost, and it lands on volunteers.

So I built **SlopShield**: an open-source, self-hostable triage engine that does that expensive work
before a maintainer spends time on a report. It checks every claim against the actual code, reproduces
the proof of concept in a locked-down sandbox, bisects to the introducing commit, drafts the CVSS and
the paperwork, and hands back one card you can act on in under a minute. Existing tools decide *who*
can contribute; SlopShield checks *what is true*.

Two principles I didn't compromise on: it never labels a person — only observable facts — and it's
honest about its limits, including that a reproduced result is "worth a look," not proof. The
benchmark deliberately never runs exploits against real software.

It's an early release and I'm looking for maintainers who'd try it on real reports and tell me where
it's wrong.

Code, design and the measured results: https://github.com/DevSurafel/slopshield

#opensource #security #maintainers #vulnerability
