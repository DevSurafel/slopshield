# Self-hosting the GitHub App and dashboard

SlopShield runs on your own infrastructure. Reports stay on it; nothing is sent anywhere unless a
repository's `slopshield.yml` turns on a cloud LLM.

You need a host with a container engine (rootless Docker or Podman, ideally with gVisor — see
[SECURITY-MODEL.md](SECURITY-MODEL.md)), a domain with HTTPS, and a GitHub App.

## 1. Create the GitHub App

GitHub → Settings → Developer settings → GitHub Apps → New GitHub App.

- **Webhook URL** `https://YOUR_DOMAIN/webhook`, and set a **webhook secret**.
- **Callback URL** `https://YOUR_DOMAIN/callback`. Leave **"Request user authorization (OAuth) during installation"
  off**: the dashboard starts its own sign-in, and one started by GitHub is refused.
- **Repository permissions** (least privilege):
  - Repository security advisories: **Read** (Write only if you set `posting.advisory_comment: true`)
  - Issues: **Read** (Write only for `posting.issue_comment` / `pr_comment`)
  - Pull requests: **Read**
  - Contents: **Read** (to clone and read the code)
  - Metadata: **Read** (mandatory)
- **Subscribe to events:** Repository advisory, Issues, Pull request, Issue comment.
- Generate a **private key** (`.pem`) and note the **App ID** and the **OAuth client id/secret**.

The app needs no more than this. If events don't arrive, check that they are ticked under
**Permissions & events** and that you accepted any new permissions for the installation.

To try it on your own computer first, without a domain, see [TRY-IT.md](TRY-IT.md).

## 2. Configure

```sh
cp .env.example .env            # fill every value; see comments in that file
openssl rand -hex 32            # SLOPSHIELD_SESSION_SECRET
openssl rand -hex 24            # SLOPSHIELD_WEBHOOK_SECRET (must match the App)
cp /path/to/app.private-key.pem ./private-key.pem
```

`SLOPSHIELD_DASHBOARD_ROLE=admin` (default) means only repository admins see a repository's queue —
the same bar as seeing its advisories on GitHub. `write` is broader; choose it deliberately.

## 3. The container engine socket

The server shells out to the engine to run the sandbox, so it needs that engine's socket. **Use a
rootless socket.** Whoever can reach the socket controls that engine, so this is the main thing to
get right.

```sh
export SLOPSHIELD_DOCKER_SOCKET=/run/user/$(id -u)/docker.sock
export SLOPSHIELD_UID=$(id -u)
docker compose up -d --build
docker compose exec slopshield slopshield sandbox build   # build the sandbox image once
```

Put the service behind a TLS-terminating reverse proxy that forwards to `127.0.0.1:8080`. The
dashboard already sends strict security headers and a tight CSP.

## 4. Install the App on a repository

Install it on a **private** repository (so advisories stay private), open the dashboard, sign in with
GitHub. You will see the queue for every repository where you are an admin.

## Storage and backups

SQLite lives in the `data` volume by default; set `SLOPSHIELD_DATABASE_URL` for PostgreSQL. The
database holds triage cards and parsed reports, which include advisory text — back it up and protect
it like the advisories themselves. Finished webhook jobs keep no payload.

## Notifications

Set `SLOPSHIELD_NOTIFY_URL` to a webhook (a Slack incoming webhook works) to get a message with a
link — never report content — when a card is ready.

## Upgrades

`git pull && docker compose up -d --build`. The schema is created on start; there are no destructive
migrations in 0.x.
