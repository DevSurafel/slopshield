# How to record the 30-second demo GIF

The README has a commented-out placeholder for `docs/demo.gif`. Here is a way to record one that
shows the whole value in about 30 seconds: a slop report caught, then a real one reproduced.

## What to show (keep it to ~30s)

1. `slopshield triage hallucinated.md --repo <project>` → the card comes back **Invalid claims**, the
   claims table full of ❌ "not found". (~10s)
2. `slopshield triage real-report.md --repo <project>` → **Ready for human**, reproduced, with the
   bisect line. (~15s)
3. Scroll the second card so the reproduction and bisect sections are visible. (~5s)

Use the fixtures if you don't want to show a real project:
`tests/fixtures/reports/hallucinated.md` and `tests/fixtures/reports/heap_overflow.md` against a built
`cfgline` fixture repo.

## Recording it

The cleanest result for a terminal is to record with [asciinema](https://asciinema.org) and convert to
GIF with [agg](https://github.com/asciinema/agg):

```sh
asciinema rec demo.cast --cols 100 --rows 40 --idle-time-limit 1.5
# run the two commands above, then exit the shell
agg --theme monokai --font-size 18 demo.cast docs/demo.gif
```

Tips:
- `--idle-time-limit 1.5` trims the dead time while the sandbox builds, so 30s of real time stays 30s.
- `--cols 100` keeps the card from wrapping.
- Pre-build the sandbox image (`slopshield sandbox build`) and warm the repo clone *before* recording,
  so the demo shows triage, not downloads.
- Keep it under ~2 MB so it loads on the README; lower `--font-size` or trim if needed.

Then uncomment the image line at the top of `README.md`.
