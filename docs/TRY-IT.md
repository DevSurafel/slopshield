# Try SlopShield, from your own computer to a real project

Do these in order. Each step shows something the one before it can't, and you can stop after any of
them.

| Step | What it shows | Needs |
|---|---|---|
| 1. Two practice reports | It tells a made-up report from a true one | Python 3.12 |
| 2. The sandbox | It reproduces a crash and finds the commit that caused it | Docker or Podman |
| 3. Old reports of a real project | How it does on real material | The project's public repository |
| 4. The GitHub App | Reports arrive by themselves | A GitHub App and a tunnel |
| 5. A pilot with a maintainer | Whether it saves anyone time | A person who gets these reports |

## 1. Two practice reports

```sh
git clone https://github.com/DevSurafel/slopshield && cd slopshield
python3.12 -m venv .venv && source .venv/bin/activate
pip install -e ".[server,dev]"
python -c "from pathlib import Path; from bench.fixtures import build_cfgline; build_cfgline(Path('../cfgline'))"
slopshield triage tests/fixtures/reports/hallucinated.md --repo ../cfgline --no-repro
slopshield triage tests/fixtures/reports/heap_overflow.md --repo ../cfgline --no-repro
```

The first must end as **Invalid claims**, the second as **Ready for human**.

## 2. The sandbox

```sh
slopshield sandbox build --allow-rootful
slopshield triage tests/fixtures/reports/heap_overflow.md --repo ../cfgline --allow-rootful
```

The build downloads about 200 MB and needs about 2 GB of disk. If the download is slow, run it again
with `--mirror http://ftp.fr.debian.org/debian` or another
[mirror](https://www.debian.org/mirror/list); it keeps what it already has.

`--allow-rootful` accepts a normal Docker daemon, which is weaker isolation. It is fine for these
practice reports. For reports from strangers, use rootless Docker or Podman, with gVisor if you can:
see [SECURITY-MODEL.md](SECURITY-MODEL.md).

## 3. Old reports of a real project

This is the most useful test, because the right answer is already known.

1. Pick a project that publishes its closed security reports. curl does, on HackerOne.
2. Pick about ten closed reports: five that were rejected and five that became advisories.
3. Copy each report's text into a file such as `report-1.md`. Keep the headings and code blocks.
4. Write down what the maintainers decided **before** you look at SlopShield's answer.
5. Check each one without running any code. The first run downloads the project's whole history,
   which can take a while:

   ```sh
   slopshield triage report-1.md --repo curl/curl --no-repro
   ```

6. Compare. Two mistakes matter:
   - **A true report scored low.** This is the worse one, since a real bug could be missed.
   - **A rejected report marked "Ready for human".** This costs the maintainer time.

Every mistake is worth an issue in this repository, with a link to the public report.

**Keep `--no-repro` here.** A proof of concept from a stranger is untrusted code. Leave out
`--no-repro` only with the sandbox from step 2 on a machine that is set up for it, and never run a
report's code directly on your computer.

A report under embargo must stay private. Don't paste one into a public issue or a cloud service.

## 4. The GitHub App on your own computer

GitHub has to reach your computer, so you need a public address. A Cloudflare quick tunnel is free
and needs no domain or account. Its address changes every time you start it.

1. Start the tunnel and note the `https://….trycloudflare.com` address:

   ```sh
   cloudflared tunnel --url http://localhost:8090
   ```

2. Create the GitHub App as in [DEPLOY.md](DEPLOY.md), with these values:
   - Webhook URL: `https://YOUR-TUNNEL.trycloudflare.com/webhook`
   - Callback URL: `http://localhost:8090/callback`
3. Fill in `.env` with `SLOPSHIELD_PUBLIC_URL=http://localhost:8090`, then start the server:

   ```sh
   set -a; source .env; set +a
   slopshield serve --port 8090
   ```

4. Install the app on **one** practice repository, open an issue there with the label `security`, and
   open <http://localhost:8090>.

If nothing shows up, open the app's **Advanced** page on GitHub:

| Recent deliveries | Cause |
|---|---|
| Nothing for your issue | The events aren't ticked under **Permissions & events**, or the app isn't installed on that repository |
| Red, "Tunnel not found" or a timeout | The tunnel was restarted and the Webhook URL is the old one |
| Red, 401 | The webhook secret on GitHub and in `.env` differ |
| Green, but no report | Look at the terminal that runs the server |

Delete the test app when you're done, or replace its secrets.

## 5. A pilot with a maintainer

Offer to run SlopShield on a few of their **already closed** reports first, so nothing depends on it.
Ask three questions:

1. Did it put any true report too low?
2. For the rejected ones, did it name the reason you had?
3. Would you have saved time?

[`launch/outreach-note.md`](launch/outreach-note.md) has a message you can adapt.

## Before you announce it

- [ ] Step 3 done on at least ten reports you picked yourself, with the mistakes written down
- [ ] One maintainer has tried it
- [ ] The demo GIF is recorded ([how](launch/record-demo.md))
- [ ] The numbers in `launch/` match [`bench/RESULTS.md`](../bench/RESULTS.md)
- [ ] No secrets in the repository or its history
- [ ] The repository is public, with issues and private vulnerability reporting turned on
