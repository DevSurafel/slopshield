# Outreach note to maintainers (template)

A short, honest note you can adapt and send to a maintainer of a project hit by high-volume reports,
offering a free pilot. Fill the [brackets]. Send it to people individually — never as a bulk mailing.
Keep it specific to their project; a generic blast is exactly the kind of noise this project is
against.

---

Subject: A tool to pre-check your incoming security reports — free pilot?

Hi [name],

I've seen [project] mentioned alongside the rise in AI-assisted security reports — the kind that are
detailed and plausible but take real time to verify. I built an open-source tool for exactly that
problem and I'd like to offer you a hands-on pilot, free, with my help setting it up.

It's called SlopShield. For each incoming report it checks the claims against your actual code,
reproduces the PoC in a locked-down sandbox, bisects to the introducing commit, and drafts the
severity and advisory — then gives you one card. It never closes or comments on anything unless you
configure it to, it's self-hostable and private by default, and it works with no LLM at all. It's
meant to complement trust lists and GitHub's limits, not replace them.

It's early (0.1), and I'm being upfront about that: a "reproduced" result is a strong hint, not proof,
and I'd want your eyes on whether it actually saves you time on real reports. That feedback is most of
why I'm reaching out.

If you're interested I can run it against a few of your recent reports (public or ones you share
privately) and show you the cards, no setup needed on your side to start. No obligation either way.

Code and the full write-up: https://github.com/DevSurafel/slopshield

Thanks for everything you maintain,
Surafel Diriba
https://devsurafel.github.io
