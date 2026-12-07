<p align="center">
  <img src="docs/logo.svg" width="96" height="96" alt="Sentkat">
</p>

<h1 align="center">Sentkat</h1>

<p align="center">
  <b>Free vulnerability alerts for the open-source libraries you use.</b><br>
  Like a meerkat on sentry duty, it keeps watch over your libraries and calls out when something is dangerous.
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-111111" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white" alt="Go 1.27">
  <img src="https://img.shields.io/badge/PostgreSQL-16%2B-4169E1?logo=postgresql&logoColor=white" alt="PostgreSQL 16+">
  <img src="https://img.shields.io/badge/Docker-ready-2496ED?logo=docker&logoColor=white" alt="Docker">
</p>

<p align="center">
  <b>English</b> · <a href="README.ko.md">한국어</a>
</p>

Your CI uploads a list of libraries (ecosystem, name, version). Sentkat checks it against OSV and CISA KEV every 15 minutes and emails the people on the project only about what needs fixing.
No source code or repository URL is ever sent or received.

This repository is the **self-hosted edition**. Run it on your own server or computer; accounts use a username and password.

## Highlights

- 🔔 **Only what needs fixing.** The first upload is checked against every known vulnerability; after that you hear only about new ones.
- 🚨 **Actively exploited first.** Vulnerabilities on the CISA KEV list are marked, and each package shows the version that fixes it.
- 🔒 **No source code leaves CI.** Only ecosystem, name and version are sent.
- 📦 **npm, PyPI, Go, Maven.** One small uploader for any CI (GitHub Actions, GitLab CI, …).
- 🪶 **Light to run.** One Go binary and PostgreSQL. No framework, build step or npm for the web UI.

## Screenshots

<p align="center">
  <img src="docs/en-project.png" width="720" alt="Project page: packages with known vulnerabilities, sorted by severity, with the fixed version">
</p>
<p align="center"><sub>Project page: affected packages by severity, with the version that fixes them</sub></p>

<p align="center">
  <img src="docs/en-mail.png" width="560" alt="Alert email: counts by severity and the most urgent packages">
</p>
<p align="center"><sub>Alert email after the first check</sub></p>

## Tech stack

| Part | Uses |
|---|---|
| Server | **Go 1.27** · gin (HTTP) · pgx (PostgreSQL driver) · goose (migrations) · bcrypt (passwords) |
| Web UI | Server-rendered HTML (Go `html/template`) + hand-written CSS. No framework, build step or npm |
| Database | PostgreSQL 16 or later |
| Uploader | Go binary `sentkat upload` + [Syft](https://github.com/anchore/syft) (builds the list) |
| Email | SMTP or Resend (server log only if neither is set) |
| Runtime | Docker · Docker Compose |

Supported ecosystems: npm, PyPI, Go, Maven.

## Try it on your computer

All you need is Docker. The database, the server and a mail catcher (Mailpit) start together. Email never leaves your machine; it only shows up in Mailpit.

```
docker compose -f compose.local.yaml up --build
```

1. Open http://localhost:8080 (use `localhost`, not `127.0.0.1`: requests are checked against this origin).
2. On the **First-time setup** screen, create the admin account (username and password). Add an email address to receive alerts there.
3. Create a project and get an upload token.
4. Upload a list:

   ```
   SENTKAT_TOKEN=skat_... SCAN_DIR=/path/to/your/project docker compose -f compose.local.yaml run --rm uploader
   ```

5. Read the alert emails at http://localhost:8025.

- On first start the server downloads all of OSV for PyPI, npm, Go and Maven (about 280,000 records, about 180 MB in the database). This takes about a minute. After that it only fetches changes every 15 minutes.
- Stop: `docker compose -f compose.local.yaml down` (add `-v` to delete the data too)

## Accounts

- The first person to open the server creates the **admin** account. Once any account exists, the setup screen is closed.
- The admin creates other accounts under **Settings › Users** with a temporary password. That person sets a new password on first sign-in.
- If someone forgets their password, the admin sets a new temporary one (this signs them out everywhere).
- Passwords are at least 10 characters and stored only as bcrypt hashes. Ten wrong attempts in a row lock the account for 15 minutes.
- Each account has its own projects. To alert other people, add their email under the project's **People** (they get alerts only after clicking the button in the confirmation email).

## Add it to CI

After you create a project, the token page shows a CI step you can copy. For the uploader, use the public image `ghcr.io/sentkat/uploader:0.1.0` (amd64 and arm64),
build your own image from `uploader.Dockerfile`, or build a binary with `go build ./cmd/uploader` and run it in CI.

```
sentkat upload --server https://your-server --token "$SENTKAT_TOKEN"
```

Let the pipeline continue even if the upload fails, so an alerting tool never blocks a deploy.

## Run it on a server

Run `go run ./cmd/sentkat`, or an image built from `Dockerfile`, next to PostgreSQL (16 or later). Pending database migrations are applied at startup.
Put HTTPS in front (Caddy, nginx, …) and set that proxy's address in `SENTKAT_TRUSTED_PROXIES`.

| Environment variable | Default | Meaning |
|---|---|---|
| `SENTKAT_DATABASE_URL` | (required) | PostgreSQL connection URL |
| `SENTKAT_SECRET` | (required) | Secret for signing links in emails (confirmation, alert details, unsubscribe), 32+ characters (`openssl rand -hex 32`) |
| `SENTKAT_ADDR` | `:8080` | Address the server listens on |
| `SENTKAT_BASE_URL` | `http://localhost:8080` | Public URL used in email links |
| `SENTKAT_OSV_URL` | public OSV bucket | Where OSV data is downloaded from |
| `SENTKAT_OSV_SYNC` | `on` | `off` skips downloading OSV and KEV (for offline development) |
| `SENTKAT_MAIL` | `log` | `log` (do not send, write to the log), `resend`, `smtp` |
| `SENTKAT_MAIL_FROM` | `Sentkat <alerts@localhost>` | Sender |
| `SENTKAT_RESEND_KEY` | | Resend API key |
| `SENTKAT_SMTP_URL` | | `smtp://user:password@host:587` or `smtps://…:465` |
| `SENTKAT_MAIL_DAILY_LIMIT` | 100 for resend, otherwise 0 | Maximum emails per day (UTC); 0 means no limit |
| `SENTKAT_TRUSTED_PROXIES` | | Front proxy addresses (comma separated, e.g. `10.0.0.0/8`). Only requests from these addresses may set the user IP via `X-Forwarded-For` |

If email is not configured (`log`), alerts are only written to the server log and everyone who signs in sees a warning at the top of the page. The same warning appears if an alert email failed to send in the last 24 hours.
Once configured, send a test email from **Settings › Mail** with an admin account. Recent sending errors are listed there too.

## Layout

```
cmd/sentkat/       server (web UI, upload API, background jobs)
cmd/uploader/      uploader that runs in CI
internal/config/   environment settings
internal/db/       PostgreSQL connection and migrations
internal/osv/      OSV parsing, severity (CVSS v3), package version matching
internal/vulndb/   initial OSV load and 15-minute incremental sync
internal/kev/      CISA KEV download (actively exploited)
internal/scan/     project matching (newly affected, resolved, reopened)
internal/alert/    building alerts and batching emails
internal/mail/     email sending (log, Resend, SMTP)
internal/web/      web UI (sign-in, users, projects, tokens, people, links in emails)
internal/token/    token issuing and hashing
internal/upload/   upload API (token check, limits, storing the list)
internal/history/  project history (list changes, vulnerabilities found and resolved, alerts, holds)
internal/cleanup/  removing finished records (unconfirmed people after 7 days, ended sessions, project history older than a year)
migrations/        database schema (goose)
```

## Tests

Tests need a real PostgreSQL. They empty the tables, so use a database just for tests.

```
SENTKAT_TEST_DATABASE_URL="postgres://localhost:5432/sentkat_test?sslmode=disable" go test -p 1 ./...
```

## License

[MIT](LICENSE)
