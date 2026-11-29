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
   | `AuditLog.Read.All` | MFA registration report |
   | `RoleManagement.Read.Directory` | Privileged role holders |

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

Tokens expire within a year. The quarterly "Check API token and certificate expiry" task is there to catch that.

### Microsoft Teams

1. In the channel that should receive notifications: **⋯** → **Workflows** → **Post to a channel when a webhook request is received**. Complete the wizard and copy the URL.
2. Env file: `TEAMS_WEBHOOK_URL=<that URL>`. Treat it as a secret: anyone holding it can post to the channel.
3. **Test connection** posts a test card.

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
| `cloud.tenable.com` | Tenable |
| `<site>.atlassian.net`, `api.atlassian.com` | Jira |
| `auvikapi.<region>.my.auvik.com` | Auvik |
| The host in your Teams workflow URL | Teams notifications |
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

Database changes apply automatically on start. Enable unattended OS security updates (`sudo apt install unattended-upgrades`).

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
