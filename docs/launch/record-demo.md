# The demo GIF

`docs/demo.gif` shows the real dashboard with demo data: the queue, a report whose bug isn't there,
and a real one that was reproduced. Record it again when the pages change.

1. Fill a dashboard with a few public or made-up reports. Never use a report under embargo.
2. Record about 30 seconds at 1100 × 700: open the low report, scroll to **What the code shows**, go
   back, open the high one, scroll to **Reproduction** and **Bisect**.
3. Keep it under 2 MB so the README loads quickly.

For a terminal version, [asciinema](https://asciinema.org) with
[agg](https://github.com/asciinema/agg) works well:

```sh
asciinema rec demo.cast --cols 100 --rows 40 --idle-time-limit 1.5
agg --font-size 18 demo.cast docs/demo.gif
```
