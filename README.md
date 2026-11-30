<h1 align="center">
  <img src=".github/assets/banner.svg" alt="Castellan" width="100%">
</h1>

A security operations workspace for a one-person security function. It pulls posture data from your vulnerability scanner (Tenable or Qualys), Microsoft Defender, Azure, Entra ID and Auvik into one place, turns it into work that largely chases itself (remediation items raised, assigned and closed against scan results; alerts triaged in bulk or by rule; incidents), and keeps the governance records the role is expected to produce: a risk register, recurring checks with a completion log, a compliance tracker that collects its own evidence, supplier and policy registers, and a monthly management report.

Every connector runs on built-in demo data until you give it credentials, so the whole app is usable from the first start.

## Run it locally

Needs Node.js 24 and pnpm.

```powershell
pnpm install
pnpm dev
```

Open <http://localhost:3000>. In development you are signed in as a stub user; the button at the bottom of the sidebar switches it between Admin and Viewer. A yellow banner lists which sources are on demo data.

To connect a real tool, copy `.env.example` to `.env.local`, fill in that tool's variables and restart. The setup guide explains where each value comes from.

## What is in it

| Area | What you get |
|---|---|
| Dashboard | Headline figures, 90-day trends, and a "needs attention" list ordered by urgency |
| Vulnerabilities | Tenable or Qualys findings, prioritised by CISA KEV and severity, with SLA due dates and time-boxed exceptions |
| Remediation | Findings grouped by the fix that clears them; owner rules; optional automatic raising with a Jira issue; reminders before and after the deadline; an item closes only when the scanner confirms the fix |
| Alerts | One queue for Defender XDR, Defender for Cloud, Entra ID and Auvik: bulk triage, time-boxed suppression rules, grouping by device or user across tools, and device or user context on each alert |
| Incidents | Timeline, playbook checklist and a printable record |
| Assets | Devices merged across tools, and the gaps between them (not scanned, no Defender agent, seen only on the network) |
| Identity | MFA gaps, privileged roles, risky users, inactive accounts, guests, expiring app secrets, Secure Score actions |
| Risks | 5×5 register with inherent and residual scoring |
| Tasks | Daily to annual checks; the completion log is your evidence |
| Compliance | Cyber Essentials, CIS Controls v8 IG1, ISO 27001:2022 Annex A, NIST CSF 2.0; controls linked to live measures and recurring tasks, an evidence log, and a suggested mapping between the frameworks |
| Registers | Suppliers, policies, and expiry dates for certificates (read automatically), domains and licences |
| Reports | Monthly management report, frozen when the month closes; print to PDF |
| Cover | One page for whoever watches security while you are away, with your instructions |
| Settings | Connector status and tests, remediation rules, SLA policy, Teams notifications, cover, audit log |

## Deploying

See [deploy/SETUP.md](deploy/SETUP.md) for the server install, Entra ID sign-in, each connector's credentials and permissions, backups and the outbound firewall list.

## Commands

| Command | Does |
|---|---|
| `pnpm dev` | Development server |
| `pnpm build` then `pnpm start` | Production build and server (requires `AUTH_MODE=entra`) |
| `pnpm test` | Unit and integration tests |
| `pnpm typecheck` | TypeScript check |
| `pnpm lint` | ESLint |
| `pnpm db:generate` | Create a migration after editing `src/server/db/schema.ts` |

## How it is put together

```
src/app/(app)/           pages
src/app/auth/            sign-in, callback, status pages
src/server/data/         queries used by pages (each checks the session first)
src/server/actions/      server actions (each built with adminAction / userAction)
src/server/connectors/   one folder per tool: live client, mapper, demo data;
                         scanner.ts is the layer Tenable and Qualys share
src/server/sync/         scheduler, runner, Teams notifications
src/server/domain/       rules: SLA, remediation, products, measures, evidence, registers
src/server/reports/      monthly report builder and month-end freeze
src/server/db/           schema, migrations runner, starter content
drizzle/                 SQL migrations (applied automatically on start)
deploy/                  systemd unit, nginx config, backup script, setup guide
tests/                   Vitest suites
```

- **Stack**: Next.js 16 (App Router), TypeScript, Tailwind, SQLite through Drizzle ORM, MSAL for Entra ID.
- **Sync** runs inside the server process on a timer. Each connector fetches vendor-shaped data (live or demo), maps it and writes it in one transaction. A connector that is configured but failing shows an error; it never falls back to demo data.
- **Demo and live never mix**: when a connector changes mode, everything it wrote is removed first.
- **One vulnerability scanner at a time** (`VULN_SCANNER`). When a live scanner replaces another, the old findings stay until the new one has synced; remediation items, exceptions and first-seen dates are then carried across by CVE, and anything that cannot be matched is written to the audit log.
- **Upgrades keep your data**: migrations run with foreign keys off and are checked afterwards; `tests/migrations.test.ts` upgrades a filled first-release database and compares.

## Security model

This app concentrates read access to your security tooling, so it is built to be a small target.

- **Sign-in** is Entra ID (authorisation code + PKCE). Sessions are server-side rows; the browser holds only a random token in an `HttpOnly`, `Secure`, `__Host-` cookie. Tokens from Entra are discarded after the role is read.
- **Roles**: `Admin` changes things, `Viewer` reads. A user with neither role is refused. Every query, route handler and server action checks the session itself; hiding a button is never the control. `tests/guards.test.ts` fails if new code skips the check.
- **Credentials** live only in the server's environment file. There is no screen for entering or viewing them. Error messages have credentials stripped before they are stored or shown.
- **Outbound calls** go only to an allow-list of hosts per connector, over HTTPS, without following redirects.
- **Least privilege**: every vendor permission is read-only. The only writes to other systems are Jira issues and comments, and Teams messages.
- **Certificate checks** connect from the server to hosts an Admin adds to the expiry register. The connection only completes a TLS handshake and reads the certificate; link-local and metadata addresses are refused, and the action is admin-only and audited.
- **Automatic actions are opt-in and bounded**: automatic raising of remediation items is off until switched on and capped per run; alert suppression rules always expire and by default cannot touch high or critical alerts.
- **Browser hardening**: nonce-based Content-Security-Policy, no framing, no caching of pages.
- **Audit log** of sign-ins, denials, changes and syncs, under Settings.
- The development stub user is refused in a production build.

## Known limits

- Live connectors were written against vendor documentation and have not been exercised against real tenants. `deploy/SETUP.md` marks the specific details to check on first connection (Tenable export filter, Qualys authentication and API versions, Auvik endpoint paths, Teams webhook host, Azure role, Graph page size for sign-in activity).
- A Qualys Cloud Agent reports only on the machine it is installed on. Switches, firewalls, access points, printers and unmanaged devices are not covered by an agent-only rollout; the Assets coverage view lists them.
- Grouping by fix follows the product the scanner names. Check what an item covers before sending it on.
- The app has no HR feed, so it cannot know who has left. Inactive-account detection (no sign-in for 90 days) is the stand-in.
- The mapping between compliance frameworks is a keyword-based suggestion to review, not an official crosswalk.
- Single instance only: the scheduler and SQLite assume one server process.
- Next.js 17 will require the Cache Components model, which this app does not use; budget a migration before upgrading.
- Framework content is identifiers and short labels only. Use your licensed copies of ISO 27001 and the CIS Controls for the full wording.
