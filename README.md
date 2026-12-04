# BakarCipher SentinelSIEM

**Security Intelligence. Unified.**  
Collect. Correlate. Detect. Respond.

SentinelSIEM is a single-workspace security operations platform. It imports endpoint and network telemetry, evaluates explainable detection rules, links alerts to incidents, and generates BakarCipher-branded reports from stored records.

## Features

- Import, normalize, and deduplicate JSON, CSV, and syslog telemetry. Search events and save filters in Log Explorer.
- Evaluate built-in and custom detection rules at ingestion. Match local IP, domain, and file-hash indicators against incoming events.
- Triage alerts, assign investigations, and track incidents with notes and timelines. Export PDF and CSV reports according to role.
- Monitor dashboard metrics, collector health, and ingestion activity. Manage users, audit records, and event retention.
- Sign in with cookie-based sessions, Argon2id password hashing, and role-based access. Account workflows support email verification, one-time reset links, and session revocation.

## Screenshots

The workspace screenshot uses the labeled synthetic authentication fixture.

| Public landing | SOC overview |
| --- | --- |
| ![SentinelSIEM landing page](docs/landing.png) | ![SOC overview with synthetic telemetry](docs/overview.png) |

## Architecture

```text
Windows Event Log / Linux files / UDP syslog → collector + SQLite delivery spool
JSON / CSV / syslog file upload                 → FastAPI ingestion
                                                   ↓
                                      Normalize → SQLAlchemy storage
                                                   ↓
                            Structured rules + local indicator matching
                                                   ↓
                  Alerts → Incident timeline → ReportLab PDF / CSV exports
                                                   ↓
                                    SSE notifications → React workspace
```

### Technology stack

React 19, TypeScript, Vite, Tailwind CSS, Radix primitives, Motion, Recharts, TanStack Query, React Router, Lucide, React Hook Form, and Zod power the web client. FastAPI, Pydantic, SQLAlchemy, Alembic, Argon2id and ReportLab power the API. Uvicorn serves it, and SQLAlchemy connects to SQLite locally or to PostgreSQL through Psycopg. Detection runs inline with bounded imports to keep the initial deployment and consistency model simple.

The React client is in `src/`, the API in `sentinel/`, database revisions in `migrations/`, and collectors in `collector/`. `fixtures/` contains synthetic demo telemetry, and `tests/` and `e2e/` contain automated checks.

## Local setup

Install Python 3.11+ with SQLite 3.35+ and Node.js 22 LTS or Node.js 24+. Run these commands from the project root.

**Windows PowerShell**

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
npm.cmd ci
.\.venv\Scripts\python.exe -m alembic upgrade head
```

If environment creation finishes without pip, use `python -m pip --python .venv install -r requirements.txt` with the system interpreter.

**Kali or other Linux**

```bash
# Install the distribution's Python venv package if python3 -m venv is unavailable.
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
cp .env.example .env
npm ci
.venv/bin/python -m alembic upgrade head
```

### Provision the administrator

Set `INITIAL_ADMIN_PASSWORD` through the process environment or the local ignored `.env` file. Set `INITIAL_ADMIN_EMAIL` and `INITIAL_ADMIN_USERNAME` to your own bootstrap identity. Use a unique temporary password of 12 to 128 characters. After migrations, API startup automatically seeds the active, verified super administrator when a password is configured and no super administrator exists. The password uses Argon2id, and first login requires a password change. Restarts preserve existing accounts and passwords. A conflicting existing username or email stops provisioning without changing that account. The CLI below invokes the same idempotent seeder. Remove the initial password from the environment after provisioning.

| Windows | Linux |
| --- | --- |
| `.\.venv\Scripts\python.exe -m sentinel.cli bootstrap-admin` | `.venv/bin/python -m sentinel.cli bootstrap-admin` |

### Start the API and frontend

Run the API and Vite in separate terminals, then open **http://localhost:5173**.

```text
Windows API    .\.venv\Scripts\python.exe -m uvicorn sentinel.main:app --host 127.0.0.1 --port 8000
Windows UI     npm.cmd run dev
Linux API      .venv/bin/python -m uvicorn sentinel.main:app --host 127.0.0.1 --port 8000
Linux UI       npm run dev
```

### Set up demo accounts

1. Use a fresh local database and synthetic telemetry. Bootstrap the Super Admin using your own private credentials. At first sign-in, change the temporary password under **Settings → Security** to unlock workspace navigation.
2. For a read-only walkthrough, register a separate Viewer account with public registration enabled and follow the one-time verification link before signing in.
3. For alert triage and incident updates, use **User Management** as the Super Admin to provision a separate SOC Analyst. Follow the one-time setup link and choose a unique password.
4. With local development email enabled, retrieve these links privately from the API console. For a hosted demo, configure SMTP, disable public registration, and issue individual invitations.

Keep credentials, account links, local environment files, and databases out of commits, screenshots, and shared logs.

### PostgreSQL and TLS

Create a PostgreSQL database owned by a dedicated application role. Set `DATABASE_URL` privately to the connection string for that role using the `postgresql+psycopg` dialect, then run `python -m alembic upgrade head` against that URL before starting the service. URL-encode password characters as needed and configure TLS to the database according to your infrastructure. SQLite is a local, single-node mode with serialized writes and a local database file. PostgreSQL provides server-side locking and shared storage.

For a hosted install, run `npm run build` and serve `dist/` through an HTTPS reverse proxy. Route `/api/*` to the loopback API, preserve SSE streaming without response buffering, cap request bodies at 2 MiB, and fall back to `index.html` for browser routes. Set `APP_ORIGIN` to the exact public HTTPS origin and enable `SECURE_COOKIES`. Restrict forwarded-header trust to the proxy, which should strip untrusted forwarding headers.

| Setting | Purpose |
| --- | --- |
| `DATABASE_URL` | SQLite development file or PostgreSQL DSN |
| `APP_ORIGIN` | Exact browser origin for same-origin CSRF checks and account links |
| `SECURE_COOKIES` | Secure cookies, HSTS, and HTTPS origin requirement |
| `PUBLIC_REGISTRATION` | Defaults to enabled for local cookie mode and disabled for secure cookie mode |
| `DEV_EMAIL` | Enables console email only for local, nonsecure origins |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM` | SMTP delivery over STARTTLS |
| `EVENT_RETENTION_DAYS` | Initial event retention in days, overridden under System Health |
| `SYSLOG_UTC_OFFSET_MINUTES` | Fixed local UTC offset for traditional syslog timestamps, defaults to 0 |
| `INITIAL_ADMIN_USERNAME`, `INITIAL_ADMIN_EMAIL`, `INITIAL_ADMIN_PASSWORD` | Bootstrap command process variables |
| `SENTINEL_COLLECTOR_TOKEN` | Dedicated collector credential, set on the collector host |

## Import, investigate, and report

1. In **Log Sources**, create a source without a collector key as the super administrator. Select **Import logs**, choose JSON, and upload [synthetic-auth.json](fixtures/synthetic-auth.json). Collector-enabled sources accept only authenticated collector submissions. Log Explorer and event exports show ingestion origin. Events from before the provenance migration have unknown origin.
2. The batch contains five failed logins from a documentation IP. Open **Log Explorer** to inspect the events and **Security Alerts** to find **Repeated failed logins**. Reimporting the same fixture demonstrates deduplication.
3. Review the rule and evidence, assign the alert, add a note, and create a linked incident. Use **Incident Center** to record triage and resolution decisions.
4. Generate an incident PDF from the case or select one of seven report scopes under **Reports**. Analysts can export CSV. The report history records export metadata.
5. To test indicator matching, import an IP indicator for `192.0.2.10` before ingesting a fresh copy in a separate demo source. The match links to the actual event. Historical records are not scanned during indicator import.

Generic JSON accepts an object or array. CSV uses a header row with the same field names. Provide `message` or `event_id`, plus optional `record_id`, `timestamp`, `hostname`, `source_ip`, `username`, `category`, `severity`, `action`, `outcome`, and JSON `metadata`. Use UTC timestamps or ISO 8601 offsets. Domain and file-hash indicators match `domain` and `file_hash` fields. Windows JSON/CSV can also use `Id`, `RecordId`, `TimeCreated`, `MachineName`, and `EventData`.

Traditional syslog lacks a year and offset. The API uses the configured fixed offset and infers the most recent matching date within its clock-skew allowance. Use explicit ISO timestamps for older archives or mixed offsets. Manual batches retain repeated rows without record IDs and deduplicate a replay of the same rows. Supply stable record IDs to distinguish identical records that arrive in separate batches.

Built-in rules cover failed authentication, success after failures, distinct affected accounts, privileged group additions, privileged logons, firewall denies, service changes, log clearing, off-hours authentication, high-volume sources, and privileged logons followed by service changes. Managers can create custom rules using allowed fields and structured exact or contains conditions. Investigators can test rules on recent historical data. Thresholds and suppression limit alert repetition. Detection indicators need analyst review.

## Collector setup

Create a collector-enabled source in **Log Sources** and store its displayed credential securely. Run the collector under an account granted read access only to the required channel or file. Use a separate spool per collector and restrict filesystem access to that spool.

```text
python collector/agent.py --api https://siem.example.org --spool collector.sqlite --windows Security
python collector/agent.py --api https://siem.example.org --spool collector.sqlite --file /var/log/auth.log
python collector/agent.py --api https://siem.example.org --spool collector.sqlite --syslog-listen 127.0.0.1:5514
```

The Windows collector uses `Get-WinEvent` with selected IDs and allowlisted event fields. Use `--windows System` for service events. The Linux collector reads an explicitly selected file and drains an open renamed file before switching to its replacement. Use rename-and-create rotation. An unread rotated file may be missed if the agent was stopped, and copy-truncate rotation can lose records. The UDP listener is opt-in and intended for loopback or a trusted network. UDP delivery is lossy and sender identity is not authenticated. Collector-to-API forwarding uses a per-source bearer key and HTTPS outside loopback. The SQLite spool retains unsent batches, tracks file offsets or Windows record IDs, and retries temporary failures. The API tracks authenticated contact separately from reader status reported by the agent. Older agents report contact only. Use `--batch` and `--max-spool-records` to configure bounds.

## Roles and retention

| Role | Capabilities |
| --- | --- |
| Viewer | Read shared workspace telemetry, dashboards, investigations, and approved PDF reports |
| SOC Analyst | Import logs and indicators, access redacted raw records, test rules, update permitted workflow items, and export CSV |
| SOC Manager | Manage custom rules, provision and manage analyst accounts, assign cases, and generate analyst activity reports |
| Super Admin | Manage workspace accounts, roles, collector keys, retention, health, and audit logs |

Blocking or changing an account's role revokes its active sessions. Staff invitations and password resets use one-time links. **System Health** displays actual API/database state, source contact, ingestion rate, storage, and rejected collector batches. Run retention through the admin screen or schedule `python -m sentinel.cli cleanup` in your operating system. Cleanup removes expired normalized events and their raw payloads, so retained cases can contain references to events that have expired.

## Verification

```text
python -m alembic check
python -m ruff check sentinel collector migrations tests
python -m pytest -q
npm run lint
npm run typecheck
npm test
npm run build
npx playwright install chromium
npm run e2e
```

Use the virtual environment interpreter for Python commands. Browser tests start isolated services on ports 5187 and 8087. Set `PLAYWRIGHT_CHANNEL=msedge` to use installed Microsoft Edge. Set `SENTINEL_SCREENSHOTS=1` to regenerate the screenshots during the browser test.

## Troubleshooting and limitations

- A missing table at API startup means the database URL and migration target need checking. Apply migrations before starting the API.
- A 403 on login or mutations can indicate an origin mismatch, missing email verification, or a role restriction. Open the exact URL configured as `APP_ORIGIN`.
- An idle collector has not contacted the API in the past five minutes. Check the collector service, key, file permissions, and HTTPS endpoint.
- This is a shared workspace with no tenant isolation. Keep public registration off for deployments with sensitive telemetry.
- Raw storage applies heuristic secret redaction. Deploy source-side minimization and use only approved data. The collector spool contains source records before server-side redaction. Upgrading preserves historical payloads and cannot reliably identify credentials that prior redaction stripped of their header labels. Review historical data and backups privately under your existing access and retention policies.
- Search is indexed filtering plus case-insensitive substring matching. Detection runs at ingestion time and may miss sequences arriving out of order across batches. Off-hours defaults use 00:00–04:59 UTC. Alert confidence is a heuristic.
- No EVTX parser, remote feed, endpoint isolation, or automated remediation is included. Contained is an analyst-recorded status.
- SQLite has local automated coverage. PostgreSQL, SMTP, and native collector channel access require deployment-specific validation.

## Developer

**Created by [BakarCipher](https://www.linkedin.com/in/bakarcipher/)**
