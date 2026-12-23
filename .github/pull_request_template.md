<!-- Thanks for contributing to SlopShield. -->

## What this changes

<!-- One or two sentences. Link an issue if there is one. -->

## Checklist

- [ ] `ruff format . && ruff check . && mypy` pass
- [ ] `pytest` passes (note if you skipped `-m sandbox` for lack of a container engine)
- [ ] New behaviour has a test; new pipeline behaviour has a fixture where it makes sense
- [ ] Any non-obvious decision is recorded in `docs/DECISIONS.md`
- [ ] No untrusted code runs outside the sandbox, and no output labels a person
- [ ] This PR contains no working exploit for real third-party software
