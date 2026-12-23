# Contributing to SlopShield

Thanks for your interest. SlopShield is young, and help is very welcome — especially real reports it
got wrong, and build recipes or fixtures for languages beyond the current set.

## Setup

```sh
python -m venv .venv && . .venv/bin/activate
pip install -e ".[server,postgres,dev]"
slopshield sandbox build        # needs Docker or Podman; see docs/SECURITY-MODEL.md
```

## Before you open a pull request

```sh
ruff format .
ruff check .
mypy
pytest                          # add -m "not sandbox" if you have no container engine
```

CI runs all of this on 3.12 and 3.13, plus the sandbox end-to-end tests, a PostgreSQL run, a
packaging check and a (non-blocking) run against real external services. Everything must be green.

## The shape of the code

- Each pipeline stage is an independent module under `slopshield/` with its own tests. Data passed
  between stages lives in `slopshield/models.py`.
- Every stage must work with **LLM = none**. The LLM layer only ever adds structured, validated
  extras; it is never required and never trusted as a source of fact.
- Anything that runs untrusted code goes through `slopshield/sandbox.py` and nowhere else. Running
  untrusted code outside the sandbox — including in tests — is not allowed.
- Output describes observable facts only. Never add anything that labels a person.

## Good first contributions

- A build recipe or a deliberately-vulnerable fixture for a language we reproduce poorly. Put fixtures
  under `tests/fixtures/` with a known introducing commit; the end-to-end test and the benchmark pick
  them up. **Do not** contribute working exploits for real third-party software.
- Better claim extraction for a report format we parse badly — add a fixture under
  `tests/fixtures/reports/` and a test.
- Docs, especially `docs/DEPLOY.md` for setups we have not tried.

Please record any non-obvious decision in `docs/DECISIONS.md`.

## Reporting bugs

Open an issue with the report or input that went wrong (redact anything sensitive) and what you
expected. For a security issue in SlopShield itself, see [SECURITY.md](SECURITY.md) instead.
