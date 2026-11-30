# Setting up SecAnalyst on your own server

This guide takes you from an empty Linux VM to a running app with Entra ID sign-in, then through connecting each tool. Connect tools one at a time: each runs on demo data until its credentials are added, and nothing else depends on it.

Items marked **Check** are details that could not be confirmed against your tenant when the app was built. Verify them the first time you connect.

## 1. What you need

- A Linux VM (Ubuntu Server 24.04 LTS or similar), 2 vCPU, 4 GB RAM, 20 GB disk.
- An internal DNS name, for example `secanalyst.corp.example`, and a TLS certificate for it from your internal CA. Every viewer's browser must trust that CA.
- Rights in Entra ID to create app registrations and grant admin consent.
- Outbound HTTPS from the server to the hosts in section 8.

## 2. Install

```bash
# Runtime, web server, tools. better-sqlite3 compiles on install, hence build-essential.
sudo apt update
sudo apt install -y nginx sqlite3 build-essential python3 git
curl -fsSL https://deb.nodesource.com/setup_24.x | sudo -E bash -
sudo apt install -y nodejs
sudo corepack enable

# Service account and directories
sudo useradd --system --home /opt/secanalyst --shell /usr/sbin/nologin secanalyst
sudo mkdir -p /opt/secanalyst /var/lib/secanalyst /var/backups/secanalyst /etc/secanalyst
sudo chown secanalyst:secanalyst /var/lib/secanalyst /var/backups/secanalyst
sudo chmod 700 /var/lib/secanalyst /var/backups/secanalyst

# Code: copy or clone the repository into /opt/secanalyst, then build
cd /opt/secanalyst
sudo pnpm install --frozen-lockfile
sudo pnpm build
sudo mkdir -p .next/cache && sudo chown -R secanalyst:secanalyst .next/cache
```

## 3. Configuration file

All settings and credentials live in one root-only file. Nothing secret is stored in the database or entered through the web interface.

```bash
sudo cp /opt/secanalyst/.env.example /etc/secanalyst/secanalyst.env
sudo chown root:root /etc/secanalyst/secanalyst.env
sudo chmod 600 /etc/secanalyst/secanalyst.env
sudoedit /etc/secanalyst/secanalyst.env
```

Set these first:

```ini
APP_BASE_URL=https://secanalyst.corp.example
DATABASE_PATH=/var/lib/secanalyst/secanalyst.db
AUTH_MODE=entra
```

`AUTH_MODE=dev` is refused in a production build, so the app will not start until section 4 is done. That is deliberate: it cannot be deployed without sign-in by accident.

## 4. Entra ID sign-in (app registration 1)

1. Entra admin centre → **App registrations** → **New registration**. Name it `SecAnalyst sign-in`. Single tenant.
2. **Redirect URI**: platform **Web**, value `https://secanalyst.corp.example/auth/callback`. It must match `APP_BASE_URL` exactly. The name only has to resolve for your users' browsers, not from the internet.
3. **App roles** → create two roles, allowed member type **Users/Groups**:
   - Display name `Admin`, value `Admin`
   - Display name `Viewer`, value `Viewer`
4. **Enterprise applications** → `SecAnalyst sign-in` → **Properties** → set **Assignment required** to **Yes**.
5. **Users and groups** → assign yourself `Admin` and each reader `Viewer`.
6. **Certificates & secrets** → upload a certificate (preferred over a client secret):

   ```bash
   sudo openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
     -subj "/CN=secanalyst-signin" \
     -keyout /etc/secanalyst/signin.key -out /etc/secanalyst/signin.crt
   sudo chown root:secanalyst /etc/secanalyst/signin.key && sudo chmod 640 /etc/secanalyst/signin.key
   # SHA-256 thumbprint for the env file:
   openssl x509 -in /etc/secanalyst/signin.crt -noout -fingerprint -sha256 | cut -d= -f2 | tr -d :
   ```

   Upload `signin.crt` to the app registration.
7. In the env file:

   ```ini
   ENTRA_TENANT_ID=<Directory (tenant) ID>
   ENTRA_SIGNIN_CLIENT_ID=<Application (client) ID>
   ENTRA_SIGNIN_CERT_THUMBPRINT_SHA256=<thumbprint from above>
   ENTRA_SIGNIN_CERT_KEY_PATH=/etc/secanalyst/signin.key
   ```

Anyone who signs in without an assigned role is refused by the app itself, which covers Global Administrators (they bypass "assignment required").

## 5. Run it

```bash
sudo cp /opt/secanalyst/deploy/secanalyst.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now secanalyst
sudo systemctl status secanalyst        # should be "active (running)"
curl -s http://127.0.0.1:3000/api/health  # {"status":"ok"}

# TLS reverse proxy
sudo mkdir -p /etc/ssl/secanalyst        # put fullchain.pem and privkey.pem here
sudo cp /opt/secanalyst/deploy/nginx.conf /etc/nginx/sites-available/secanalyst
sudoedit /etc/nginx/sites-available/secanalyst   # set server_name, uncomment the allow/deny lines
sudo ln -s /etc/nginx/sites-available/secanalyst /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx

# Host firewall: HTTPS in, nothing else
sudo ufw allow from 10.20.0.0/16 to any port 443 proto tcp
sudo ufw allow OpenSSH && sudo ufw enable
```

Browse to `https://secanalyst.corp.example` and sign in. You should land on the dashboard with a yellow "Demo data" banner.

Logs: `sudo journalctl -u secanalyst -f`

## 6. Connect your tools

After each change to the env file: `sudo systemctl restart secanalyst`, then **Settings → Connectors → Test connection**, then **Sync now**. When a connector switches from demo to live, its demo data is deleted first, including any remediation items or triage notes you made against demo records.

### Microsoft: Defender XDR, Entra ID and Defender for Cloud (app registration 2)

One read-only app registration serves all three. Keep it separate from the sign-in registration so a problem with one does not expose the other.

1. **New registration** → `SecAnalyst connectors`, single tenant, no redirect URI.
2. **API permissions** → **Microsoft Graph** → **Application permissions**, add and then **Grant admin consent**:

   | Permission | Used for |
   |---|---|
   | `SecurityIncident.Read.All` | Defender incidents |
   | `SecurityAlert.Read.All` | Alerts inside those incidents |
   | `SecurityEvents.Read.All` | Microsoft Secure Score |
   | `ThreatHunting.Read.All` | Optional. List of devices with a Defender agent, for the coverage view |
   | `IdentityRiskyUser.Read.All` | Risky users (needs Entra ID P2; without it that panel says "not available") |
   | `AuditLog.Read.All` | MFA registration report, and sign-in activity |
   | `RoleManagement.Read.Directory` | Privileged role holders |
   | `User.Read.All` | Optional. Inactive accounts and guests. Sign-in activity also needs Entra ID P1 |
   | `Application.Read.All` | Optional. App registration secrets and certificates that are about to expire |

   Without the optional permissions those sections say "not available" and the rest of the sync carries on.
   **Check**: the user list is fetched 120 at a time because Graph limits the page size when sign-in activity is requested; if the sync reports a page-size error, that figure in `src/server/connectors/entra/index.ts` is the place to look.

   Every permission is read-only. The app never writes to Microsoft 365 or Azure.
3. Create and upload a certificate exactly as in section 4, as `connector.key` / `connector.crt`.
4. For Defender for Cloud: in each Azure subscription, **Access control (IAM)** → add role assignment **Security Reader** to `SecAnalyst connectors`.
   **Check**: if recommendations come back empty, also assign **Reader**.
5. Env file:

   ```ini
   ENTRA_CONNECTOR_CLIENT_ID=<Application (client) ID>
   ENTRA_CONNECTOR_CERT_THUMBPRINT_SHA256=<thumbprint>
   ENTRA_CONNECTOR_CERT_KEY_PATH=/etc/secanalyst/connector.key
   AZURE_SUBSCRIPTION_IDS=<id>,<id>
   ```

   Defender and Entra go live as soon as the first three are set. Azure also needs the subscription IDs.

### Tenable Vulnerability Management

1. In Tenable, create a dedicated user, for example `svc-secanalyst`, with the **Basic** role and **Can View** permission on all assets.
2. Sign in as that user → **My Account** → **API Keys** → **Generate**.
3. Env file: `TENABLE_ACCESS_KEY=` and `TENABLE_SECRET_KEY=`.

The first sync exports every open finding and can take several minutes. **Check** the open counts against the Tenable console after it finishes: the export uses a `first_found` filter of zero to get full history, and if your totals are short, that filter is the first place to look (`src/server/connectors/tenable/index.ts`).

### Qualys VMDR (instead of Tenable)

Only one vulnerability scanner is in use at a time.

1. In Qualys, create a dedicated user, for example `svc-secanalyst`, with the **Reader** role and API access, and put every asset group you want reported into its scope. A Reader sees only the hosts in its assigned asset groups, and Cloud Agent hosts only if they are licensed for VM.
2. Find your platform's API server at <https://www.qualys.com/platform-identification/>. It starts with `qualysapi.`, for example `https://qualysapi.qg1.apps.qualys.co.uk` for UK1.
3. Env file:

   ```ini
   VULN_SCANNER=qualys
   QUALYS_API_URL=https://qualysapi.<your platform>
   QUALYS_USERNAME=svc-secanalyst
   QUALYS_PASSWORD=<password>
   ```

4. **Test connection** reads one host and a few KnowledgeBase entries and says which of the two failed.

**Check** on first connection:

- **KnowledgeBase access.** Qualys has to enable KnowledgeBase API access for a subscription. Without it the test names the KnowledgeBase as the failure; ask Qualys Support to enable it.
- **Authentication.** The connector uses HTTP Basic authentication with the `X-Requested-With` header, which Qualys documents as supported. Some of Qualys's newest examples show only token authentication; if the test returns 401 with correct credentials on your platform, that is the cause and the connector needs its token option added (`src/server/connectors/qualys/index.ts`).
- **API versions.** It calls Host List v6, Host List Detection v6 and KnowledgeBase v4, the versions current in late 2026. Qualys retires versions on a published schedule; an end-of-life error means the three paths at the top of that file need raising.
- **Rate limits.** A full sync makes a handful of calls. If Qualys answers that the hourly allowance is spent, the sync fails with that message and the next scheduled run retries.
- **Counts.** Compare open counts with the VMDR console after the first sync. Only confirmed vulnerabilities are imported; potential and information-gathered detections, and anything ignored or disabled in Qualys, are left out.

**Severity.** Qualys rates severity 1 to 5. The app bands by CVSS score (9 and above critical, 7 and above high, 4 and above medium), which keeps the Cyber Essentials 14-day rule for scores of 7 and above, and falls back to Qualys's own level when there is no CVSS score.

**Agent-only estates.** A Cloud Agent reports only on the machine it runs on. Firewalls, switches, access points, printers, hypervisor hosts and anything unmanaged will not appear in Qualys at all. **Assets → Coverage gaps** lists every device another tool can see that the scanner cannot; treat that list as unscanned kit and decide how each item will be checked (a Qualys scanner appliance, or firmware tracking by hand).

**Switching from Tenable.** Set `VULN_SCANNER=qualys` with the Qualys credentials in place and restart. Tenable's findings stay on screen until Qualys has completed a sync. Then remediation items and exceptions are moved to the matching Qualys vulnerabilities by CVE, each finding keeps the earlier first-seen date so no deadline restarts, and Tenable's data is removed. Anything that could not be matched is listed in **Settings → Audit log** under `scanner.`. Take a backup first (section 7).

### Remediation rules

Under **Settings → Remediation rules**:

1. Add **owner rules** so items are assigned without you: by device type (`server` → Infrastructure), device name (`HL-SQL*`) or product (`*chrome*`). Rules are checked top to bottom. A rule can carry a Jira account ID to assign the issue; it is the last part of that person's Jira profile URL.
2. Decide whether to **raise items automatically**. It is off until you switch it on. The page shows how many items it would raise with the settings as saved, and the per-sync ceiling stops a first run flooding Jira.

Whether or not automatic raising is on, the app adds newly found vulnerabilities to the item for their product, comments on the Jira issue before and after the deadline, and closes an item only when the scanner stops reporting the problem.

### Jira Cloud

1. Decide the project that will receive security issues and note its key, for example `SEC`.
2. Create an API token. Either:
   - a normal token for a service user at <https://id.atlassian.com/manage-profile/security/api-tokens>, or
   - a scoped token for a service account, limited to that project, with scopes to read projects and to read and write issues. Scoped tokens also need `JIRA_CLOUD_ID` (find it at `https://<site>.atlassian.net/_edge/tenant_info`).
3. Env file:

   ```ini
   JIRA_BASE_URL=https://yourcompany.atlassian.net
   JIRA_EMAIL=svc-secanalyst@yourcompany.example
   JIRA_API_TOKEN=<token>
   JIRA_PROJECT_KEY=SEC
   JIRA_ISSUE_TYPE=Task
   ```

The token needs to create issues and add comments in that project (reminders and "now also covers" notes are posted as comments). Tokens expire within a year. The quarterly "Check API token and certificate expiry" task is there to catch that, and you can add the token to **Registers → Expiry dates** to be warned in Teams.

### Microsoft Teams

1. In the channel that should receive notifications: **⋯** → **Workflows** → **Post to a channel when a webhook request is received**. Complete the wizard and copy the URL.
2. Env file: `TEAMS_WEBHOOK_URL=<that URL>`. Treat it as a secret: anyone holding it can post to the channel.
3. **Test connection** posts a test card.
4. Optional, for cover while you are away: create a second workflow in the deputy's chat or channel and set `TEAMS_COVER_WEBHOOK_URL=<that URL>`. Messages are copied there only while cover is switched on under **Settings → SLA, notifications and cover**.

**Check**: the app accepts workflow URLs on `*.logic.azure.com` and `*.api.powerplatform.com`. If yours is on another host the test will say so; set `TEAMS_WEBHOOK_HOST_ALLOW=<that exact host>`. The workflow belongs to whoever created it, so create it from an account that will not be disabled.

### Auvik

1. In Auvik, create a user for the integration with a read-only role, and generate an API key for it.
2. Env file: `AUVIK_REGION=` (the part of your Auvik URL such as `eu1`), `AUVIK_USERNAME=`, `AUVIK_API_KEY=`.

**Check**: the endpoint paths and field names in `src/server/connectors/auvik/index.ts` follow Auvik's published v1 API but were not tested against a live tenant. Compare them with `https://auvikapi.<region>.my.auvik.com/docs` on first connection.

### CISA KEV

On by default, no credentials. Set `KEV_FEED=off` if the server cannot reach `www.cisa.gov`.

## 7. Backups

```bash
sudo chmod +x /opt/secanalyst/deploy/backup.sh
sudo cp /opt/secanalyst/deploy/secanalyst-backup.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now secanalyst-backup.timer
```

This writes a verified copy to `/var/backups/secanalyst` each night and keeps 14 days. Include that folder in your normal server backup so a copy leaves the machine.

To restore: stop the service, replace `/var/lib/secanalyst/secanalyst.db` with a backup file (delete any `.db-wal` and `.db-shm` beside it), fix ownership, start the service. Practise this once a quarter; there is a recurring task for it.

## 8. Outbound firewall allow-list

All TCP 443.

| Host | Why |
|---|---|
| `login.microsoftonline.com` | Sign-in and connector tokens |
| `graph.microsoft.com` | Defender XDR, Entra ID |
| `management.azure.com` | Defender for Cloud |
| `cloud.tenable.com` | Tenable, if used |
| `qualysapi.<your platform>` | Qualys, if used |
| `<site>.atlassian.net`, `api.atlassian.com` | Jira |
| `auvikapi.<region>.my.auvik.com` | Auvik |
| The host in your Teams workflow URL (and the cover workflow URL, if set) | Teams notifications |
| Each host and port in **Registers → Expiry dates** that is set to check automatically | Reading that certificate's expiry date (TLS handshake only, usually internal hosts) |
| `www.cisa.gov` | KEV feed |
| `registry.npmjs.org`, `deb.nodesource.com`, OS mirrors | Installing and updating only |

Behind a TLS-inspecting proxy, add to the env file: `NODE_EXTRA_CA_CERTS=/path/to/proxy-ca.pem` and, if the proxy is explicit, `NODE_USE_ENV_PROXY=1` with `HTTPS_PROXY=`.

## 9. Keeping it patched

Next.js publishes security releases monthly. To update:

```bash
cd /opt/secanalyst
sudo git pull            # or copy the new release in
sudo pnpm install --frozen-lockfile
sudo pnpm build
sudo chown -R secanalyst:secanalyst .next/cache
sudo systemctl restart secanalyst
```

Database changes apply automatically on start. Run the backup first (`sudo systemctl start secanalyst-backup.service`): an update can change the database structure, and the backup is your way back. If a migration ever leaves the data inconsistent the service refuses to start and says so; restore the backup and report it. Enable unattended OS security updates (`sudo apt install unattended-upgrades`).

## 10. If you would rather use Windows Server

The app itself is the same. The differences:

- Install Node.js 24 LTS and the Visual Studio Build Tools (C++ workload) so `better-sqlite3` can compile.
- Run `node node_modules\next\dist\bin\next start -H 127.0.0.1 -p 3000` as a Windows service using a service wrapper such as WinSW, under a dedicated low-privilege account, with the settings from `.env.example` supplied as the service's environment variables.
- Use IIS with URL Rewrite and Application Request Routing as the reverse proxy, with a certificate from AD CS. Preserve the host header (`preserveHostHeader="true"`) and disable response buffering for the proxied site.
- Restrict the env/config and the database folder with NTFS permissions to that service account and administrators.
- Replace `backup.sh` with a scheduled task that runs `sqlite3.exe secanalyst.db "VACUUM INTO '...'"`.

These Windows steps were not tested as part of the build.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| Service will not start, log says `AUTH_MODE=dev is refused` | Set `AUTH_MODE=entra` and the `ENTRA_SIGNIN_*` values |
| Sign-in returns "could not be matched to your browser" | `APP_BASE_URL` does not match the address in the browser, or cookies are blocked |
| Signed in but "You do not have access" | The account has no Admin or Viewer role assigned in Enterprise applications |
| Forms fail with an origin error | nginx is not passing `Host` through unchanged |
| Connector shows Error | Open Settings → Connectors: the message is the vendor's own reason, with credentials removed |
| A connector stays on Demo after adding credentials | The service was not restarted, or a variable name is misspelt |
| Service will not start, log says both Tenable and Qualys credentials are set | Set `VULN_SCANNER=tenable` or `VULN_SCANNER=qualys` |
| Tenable or Qualys shows "Not in use" | The other scanner is selected by `VULN_SCANNER` |
| Qualys test says the KnowledgeBase is not readable | KnowledgeBase API access is not enabled for the subscription; ask Qualys Support |
| A remediation item stays "Fix reported, awaiting scan" | The scanner still reports the problem on the devices listed on the item's page; it closes at the first clean scan |
| Service will not start after an update, log says a migration left broken references | Restore the backup taken before the update |
