# Security policy

## Reporting a vulnerability in SlopShield

Please report privately through GitHub's **"Report a vulnerability"** button on the repository's
Security tab (Security → Advisories → Report a vulnerability). If you cannot use that, open a minimal
issue asking for a private channel, without details.

Please do not open a public issue for a vulnerability first.

What to expect: an acknowledgement within a few days, and an honest estimate of a fix timeline once
we have reproduced it. As a small project the timelines are best-effort. We will credit you in the
advisory unless you prefer otherwise.

## Scope worth special attention

SlopShield runs untrusted proof-of-concept code on purpose. The isolation boundary and its limits are
documented in [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md). Reports especially worth sending:

- a way for a PoC to escape the sandbox or reach the network from inside it;
- a way to make the reproduction oracle report a crash that is not in the project's code (faking a
  `reproduced` verdict);
- a way for report or PoC content to inject into a Triage Card, a posted comment, or the dashboard;
- a way for a pull request or a report's commit to change the effective `slopshield.yml`;
- a way for a dashboard user to see a repository they do not maintain.

## Supported versions

0.x is pre-release; only the latest release gets fixes.
