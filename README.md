<h1 align="center">
  <img src="web/src/logo.webp" width="112" height="112" alt=""><br>
  Crowdsec Cloud
</h1>

Run a private CrowdSec control plane on your homelab with Docker Compose.
Investigate alerts across hosts, manage bans and blocklists, and see what
your bouncers blocked. One Go binary serves the console and stores state in SQLite.

[Quickstart](#homelab-quickstart) · [Connect an engine](#connect-an-existing-engine) ·
[Backups](#back-up-and-upgrade) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) ·
[Noncommercial license](LICENSE)

[![Security Overview showing fleet health, alert activity by scenario, decision origins and source geography](docs/screenshots/overview.png)](docs/screenshots/overview.png)

| Alert Explorer | Remediation Metrics |
| --- | --- |
| [![Alerts grouped by IP, with country, last activity, scenarios and expandable evidence](docs/screenshots/alert-explorer.png)](docs/screenshots/alert-explorer.png) | [![Dropped packets, requests and bytes with an hourly trend and per-bouncer totals](docs/screenshots/remediation-metrics.png)](docs/screenshots/remediation-metrics.png) |

Screenshots use synthetic data. Select an image to see it at full size.

Keep the stock CrowdSec Security Engine, local API (LAPI) and bouncers.
Point each engine's central API (CAPI) client at this service. Bouncers still
talk to their local engine. This project is independent of CrowdSec and does
not include CrowdSec's hosted threat intelligence or community blocklist.

**Trust boundary:** use one deployment per trusted fleet. Engines can influence
each other's bans. Keep watcher registration off the public internet.

## License and intended use

I’m a big fan of CrowdSec. I built this for my own homelab so I could run a
private control plane without paying for an enterprise plan. It isn’t meant
to replace CrowdSec or its supported commercial offerings.

This project is **source-available**, not OSI open source. You can inspect,
modify and share it under [PolyForm Noncommercial 1.0.0](LICENSE).
Commercial use is not permitted. Third-party software, assets and data
remain subject to their own terms.
If you're deploying for a business, please purchase
[CrowdSec](https://www.crowdsec.net/pricing) instead.

## Homelab quickstart

Install Docker with Compose v2 or newer. The [prebuilt image](https://github.com/ashwnn/crowdsec-cloud/pkgs/container/crowdsec-cloud)
runs on Linux amd64 and arm64. No Git checkout, build toolchain, hosted
CrowdSec account or separate database is required.

To pull just the image:

```sh
docker pull ghcr.io/ashwnn/crowdsec-cloud:latest
```

For a new deployment, download the Compose file and settings template.
Compose pulls the image automatically, so you can skip the command above.

```sh
mkdir crowdsec-cloud
cd crowdsec-cloud
umask 077
base=https://raw.githubusercontent.com/ashwnn/crowdsec-cloud/main
curl -fsSLO "$base/docker-compose.yaml"
curl -fsSLO "$base/.env.example"
cp -n .env.example .env
```

Edit `.env` and set `CROWDSEC_CLOUD_CONSOLE_PASSWORD` to a unique password
of 16–72 bytes between the single quotes. If you change the loopback port,
update both `CROWDSEC_CLOUD_PORT` and `CROWDSEC_CLOUD_PUBLIC_URL`.

```sh
docker compose up -d --wait
docker compose ps
```

Visit `http://127.0.0.1:8080/console/` and sign in as `admin`. The bootstrap
password is only read to create the first administrator. After verifying sign-in,
remove it from `.env` and recreate the container with `docker compose up -d`.
Changing the environment does not reset the account. Back up the `state` volume;
`docker compose down -v` deletes it.

Prefer a local build? Follow the [source build instructions](CONTRIBUTING.md#run-a-development-build).

### Public HTTPS

Leave the Docker port bound to loopback. Set
`CROWDSEC_CLOUD_PUBLIC_URL=https://crowdsec.example.net/` in `.env` and point
your existing HTTPS reverse proxy at `127.0.0.1:8080`. For Caddy running on
the same host with public DNS and TLS access:

```caddyfile
crowdsec.example.net {
    header Strict-Transport-Security "max-age=31536000"
    reverse_proxy 127.0.0.1:8080
}
```

Do not publish the cleartext backend on a LAN or the internet. A proxy in
Docker must be able to reach the backend through a private Docker network,
not via a public port. The public origin must match the browser address and
is also used for watcher list downloads. Do not log list URL query strings.
The login limiter trusts only the immediate TCP peer, not forwarded
addresses; behind a proxy, use a per-client limit at the proxy as well.

## Connect an existing engine

For homelab onboarding, sign in as an admin and open **Fleet → Add engine**.
Create a unique watcher and copy the displayed `online_api_credentials.yaml`
before leaving the page. On the CrowdSec host, place it at the path configured
in `api.server.online_client.credentials_path` (normally
`/etc/crowdsec/online_api_credentials.yaml`), make it readable only by the
engine's account, and restart CrowdSec. Bouncers keep using the engine's LAPI.
Use the public HTTPS URL before provisioning watchers on other hosts.

For a private reverse-proxy CA, install that proxy's CA in the agent host or
container trust store. If running the binary with direct TLS, supply
`--tls-cert server.crt --tls-key server.key --tls-ca ca.crt` to also offer the
public CA certificate in Fleet. Do not supply the CA private key.

For scripted provisioning instead:

```sh
umask 077
docker compose exec -T cloud crowdsec-cloud provision --machine edge-01 \
  --public-url https://crowdsec.example.net/ > online_api_credentials.yaml
```

Place the generated YAML at the engine's `api.server.online_client.credentials_path`.
Ensure the public origin actually routes to the configured listener, and install the CA
in the engine's OS or container trust store if using a private CA. Restart the
engine. Bouncers still point at the engine's LAPI. Upstream `cscli capi register` targets the hosted API;
use the Fleet form or provisioning command above. HTTP registration is disabled unless
`CROWDSEC_CLOUD_REGISTRATION_TOKEN` is set and supplied as a bearer token.
The SQLite file contains sensitive state and must be backed up and protected.

### Back up and upgrade

Back up the whole `state` volume while the service is stopped; this preserves
SQLite data, signing keys, users, and watcher registrations. From the Compose directory,
save a private copy of `.env` and the reverse proxy configuration separately.
For a consistent volume backup:

```sh
umask 077
docker compose stop cloud
docker compose run --rm -T --no-deps --entrypoint tar cloud \
  -C /data -czf - . > "crowdsec-state-$(date +%F).tar.gz"
docker compose start cloud
```

Store the archive privately. To restore, stop the service and extract the
archive into a fresh `state` volume as the service user, before starting the
service. Never run `docker compose down -v` on the live installation.

`latest` follows successful builds of `main`. To pin a build, set
`CROWDSEC_CLOUD_IMAGE=ghcr.io/ashwnn/crowdsec-cloud:sha-<full-commit>` in `.env`,
using a published tag. To upgrade, back up first, update the pin if set, then run:

```sh
docker compose pull
docker compose up -d --wait
docker compose ps
```

Switching from a source build? Replace `docker-compose.yaml` in the same
directory, preserving your `.env`, local customizations and Compose project
name so the `state` volume is reused.

Migrations run on startup. If an older binary cannot read an upgraded
database, restore the pre-upgrade backup rather than starting it against
the migrated volume.

## Private CAPI v3

| Endpoint | Purpose |
| --- | --- |
| `POST /v3/watchers`, `POST /v3/watchers/login` | Gated registration and machine authentication. |
| `POST /v3/signals` | Accept gzip or JSON (6 MiB decoded, 200 signals); retain normalized source, scenario, reporting agent, receipt time and selected evidence including optional country code/ASN. Context keys are opt-in. |
| `POST /v3/metrics/`, `POST /v3/usage-metrics` | Keep the latest report of each kind per authenticated watcher. |
| `GET /v3/decisions/stream` | Startup snapshot or per-machine delta, respecting community and additional pull toggles. |
| `GET /v3/lists/{list}` | Read a linked blocklist or allowlist. The stream supplies a short-lived, list-specific key; redact query strings from proxy access logs. |

Each agent needs its own machine ID. The CAPI stream has no acknowledgement
for delivered additions; restart the engine for a fresh snapshot after a lost
response. Withdrawn bans are repeated until their original expiry. Linked feed
entries may persist in the LAPI until their three-hour decision TTL because the
engine does not immediately remove entries from an empty list.

### Private polling API (PAPI)

Set `CROWDSEC_CLOUD_PAPI=true` on the server (off by default) to opt all of
its engines into private PAPI. Newly generated engine credentials include
`papi_url` pointing at the same private origin as `url`. For an existing
engine, add that field manually and restart after it has obtained a new
CAPI token (a cached token from before opt-in will not have the enrollment
claims). Use CrowdSec v1.8.3 or a compatible engine.

Console ban, unban and allowlist changes trigger an authenticated PAPI
`management/force_pull` order. This tells the engine to reconcile with
the same targeted CAPI stream immediately rather than installing duplicate
PAPI decisions alongside those it already gets from CAPI. Bouncer update
frequency still determines when the change takes effect at the firewall.
The `SECOPS` claim is local protocol compatibility, not an entitlement to
CrowdSec's hosted services.

## Reputation, policy and feeds

For each IP reported in the last 24 hours, each distinct watcher contributes
25 points. At 75 points the IP gets a community ban that expires one hour
after the latest report. A manual ban for that IP takes precedence; an allow
overrides overlapping bans and feed entries. Use only trusted watchers: three
compromised or misconfigured agents can cause a shared ban.

```sh
./crowdsec-cloud policy --action allow --value 192.0.2.0/24 --duration 24h --reason 'Trusted office'
./crowdsec-cloud policy --action ban --value 203.0.113.4 --remove --reason 'Reviewed'
```

Policy changes and their reasons are recorded in the SQLite audit table.

No external feeds are contacted by default. Run these commands explicitly
(or schedule them against the server database) to import a feed:

```sh
./crowdsec-cloud refresh-feed --source spamhaus-drop
./crowdsec-cloud refresh-feed --source tor-exits
```

[Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) © The
Spamhaus Project SLU. The database preserves the upstream publication metadata
and replaces the IPv4 and IPv6 snapshots together. Imported records expire after
48 hours; review the [DROP terms](https://www.spamhaus.org/drop/terms/) before
redistributing the data. The [Tor exit list](https://check.torproject.org/torbulkexitlist)
expires after 24 hours and labels IPs without increasing their score. The
Blocklists page offers an opt-in Ban mode for engine delivery; switch back
to Label only to stop distributing Tor exits as bans. Previously delivered
entries may persist until the engine's linked-list decision TTL.

The catalogue also offers GreenSnow, SSL Proxies, BotScout, Cybercrime
Tracker, CruzIT, VoIP Blacklist, and Free SOCKS Proxies. Review each upstream
provider's terms and freshness before enabling. These snapshots start disabled,
expire after 48 hours, and should be renewed daily via Refresh or a scheduled
`refresh-feed --source ID` command. Dyndns/Ponmocup and Xroxy have no current
FireHOL snapshot. The two named OTX lists are not included because their
public pulse IDs were not verified.

## Console accounts and automation

Use **Alerts → Grouped by source** to triage repeat activity. Expand the
activity interval for first-seen times or open a source's alert count to see
individual signals. Select a scenario, IP or alert for details. Use **Back to
alerts** to return to your filtered results.

The alert explorer supports CIDRs, scenario and engine filters, and CSV exports
of up to 10,000 rows from the selected time range. Exports omit context fields.
To prune alerts at startup and hourly, set `CROWDSEC_CLOUD_ALERT_RETENTION`
(for example `2160h` for 90 days, minimum `24h`). Unset means no pruning.
Alert context is not collected by default. Set `CROWDSEC_CLOUD_ALERT_CONTEXT_KEYS`
to a comma-separated list of exact upstream context keys to retain only those
fields. Do not opt in to credentials, request bodies, or other sensitive fields.
Turning collection off does not remove context already stored; retention removes
it along with its alert.

On a CrowdSec engine, configure the Console context mapping with
`cscli lapi context add --key target_user --value evt.Meta.target_user` (or edit
the engine's `console/context.yaml`). Run `cscli console enable context` and
restart the engine. Set `CROWDSEC_CLOUD_ALERT_CONTEXT_KEYS=target_user` on the
control plane to retain that field.

Open an engine in **Fleet** to set its name and tags, rotate or revoke its
credentials, archive it, or delete its history. Targeted bans and feed
subscriptions can match a specific engine or all engines with one tag.
Adding a subscription scopes that feed to its subscribers; a scoped feed with
no subscribers is no longer delivered. Decisions already downloaded by an
engine may remain in its LAPI until the next refresh or their expiry.

**Alerts** uses locally bundled [flag-icons](https://github.com/lipis/flag-icons)
SVGs alongside country names. Action notifications stay in the console. Press
F8 to focus notifications and Escape to dismiss one.

**Remediation Metrics** groups bouncer reports into five-minute intervals for
ranges up to six hours, hourly intervals through three days, and daily intervals
beyond that. Filter by engine or tag and expand a bouncer to inspect origins.
Gaps mean no report. If bytes are absent, you can opt into an estimate of
512 bytes per packet. Projected savings are estimates, not measured counters.

**Attack Surges** compares the last completed UTC hour, after a five-minute
ingestion grace period, with the mean of reported hours in the preceding day.
It requires six historical hours and at least three times the mean. The console
uses a 50-packet minimum; admins can set a different minimum per notification
rule. Remediation samples are retained for 90 days.

Configure named notification destinations using the JSON environment variable
`CROWDSEC_CLOUD_NOTIFICATION_DESTINATIONS`. Supported objects are:

| Kind | Fields |
| --- | --- |
| `slack` | `kind`, `url` (Slack incoming webhook URL) |
| `discord` | `kind`, `url` (Discord webhook URL); optional `username`, `avatarURL`, and `logoURL` (public HTTPS images) |
| `webhook` | `kind`, `url` (HTTPS endpoint receiving JSON) |
| `smtp` | `kind`, `address` (host:465), `from`, `to`, optional `username` and `password` |

For example: `{"operations":{"kind":"webhook","url":"https://alerts.example.net/surge"}}`.
Treat webhook URLs and SMTP passwords as secrets. Destination connections are
restricted to public addresses, implicit TLS, and no redirects. Delivery is
retried up to three attempts during the corresponding evaluation hour.

Under **Blocklists → Delivery destinations**, create a destination and subscribe
it to one or more feeds. Save the private URL when issued; rotation immediately
invalidates the old link. Credentials expire after 90 days. URLs contain a
secret: use HTTPS and configure proxy access logs to omit the query string
for this endpoint. Clients that support headers can instead send the key as
`Authorization: Bearer <key>`.

Plain text, pfSense URL Table, and OPNsense URL Table (IPs) use one address or
CIDR per line. MikroTik emits RouterOS address-list commands and nginx emits
`deny` directives; retrieve and apply them using the device's own automation.
Cloudflare emits the JSON items used by the Lists API; it does not upload
them for you. Disabled and expired entries, Tor labels, and entries overlapping
the private allowlist are omitted.

The published image includes the embedded console. For a native
build, use Node 24 and build the frontend before compiling Go:

```sh
(cd web && corepack pnpm install --frozen-lockfile && corepack pnpm build)
go build ./cmd/crowdsec-cloud
```

Admin accounts manage users and tokens in **Settings**. Viewer accounts can
read the operational views but cannot change settings. Password changes
invalidate that user's sessions and automation tokens. Tokens are displayed
once and expire after 30 days. Pass them as `Authorization: Bearer …` to
`GET /api/v1/automation/status` for aggregate watcher and signal counts; they
cannot authenticate to CAPI or the browser console.
In **Account Security**, each user can register a passkey on a secure origin
or enable a six-digit authenticator code. Save the
setup key securely before enabling it; password resets do not bypass two-step
sign-in. The same code cannot be used twice, so wait for the next code if needed
after enrollment.

The overview charts the last 24 hourly buckets; geography is based only on
metadata supplied by watchers. Its simplified basemap uses [Natural Earth
5.1.2](https://github.com/nvkelso/natural-earth-vector/tree/v5.1.2/geojson)
([public domain](https://www.naturalearthdata.com/about/terms-of-use/)). Fleet
shows alert history and the freshness of metrics. Topology shows bouncers
present in the latest stored metrics, grouped under the watcher reporting
their local API; an unreported bouncer is not necessarily offline.
Community feeds are refreshed on demand. The console records a size sample
for each refresh day and shows the latest 30 days. Use the CLI with a local
scheduler for periodic imports; disabling a feed prevents its cached entries
from being distributed.

Use `docker compose exec -T cloud crowdsec-cloud` for the policy and feed
commands above. Outside Compose, `serve` also supports direct TLS with
`--tls-cert` and `--tls-key`, and `--console` keeps the console enabled after
the bootstrap password has been removed.

## Independent IP intelligence

Open an address from the Alert Explorer, or request
`GET /api/console/intelligence/ip/{ip}` with a console session. The report
shows seven-day local alert and reporting-engine counts, the last local
observation, active bans, and enabled feed matches (including Tor status).
This evidence is not a safety verdict and does not automatically ban addresses.

Set `CROWDSEC_CLOUD_CTI_FEODO=true` to opt in to the
[abuse.ch Feodo Tracker](https://feodotracker.abuse.ch/blocklist/) recommended
botnet C2 list ([CC0; provider terms](https://abuse.ch/terms-of-use/)).
The service downloads and caches the whole feed at most every 15 minutes.
It never sends individual lookup addresses to the provider. Snapshots older
than one hour are marked stale. SSLBL's IP feed is deprecated and is not used.

Other sources are also off by default:

| Source | Enable from the server environment |
| --- | --- |
| [DB-IP.com Country and ASN Lite](https://db-ip.com/db/lite.php), CC BY 4.0 | Set `CROWDSEC_CLOUD_CTI_DBIP_COUNTRY` and/or `CROWDSEC_CLOUD_CTI_DBIP_ASN` to locally downloaded CSV or CSV.GZ paths. No online requests are made. |
| [GreyNoise Community](https://docs.greynoise.io/docs/using-the-greynoise-community-api) | Set `CROWDSEC_CLOUD_CTI_GREYNOISE=true`; optionally provide `CROWDSEC_CLOUD_CTI_GREYNOISE_KEY`. |
| [Shodan InternetDB](https://book.shodan.io/developer-apis/internetdb/) | Set `CROWDSEC_CLOUD_CTI_INTERNETDB=true`. |
| [ThreatFox](https://threatfox.abuse.ch/api/) | Provide `CROWDSEC_CLOUD_CTI_THREATFOX_KEY`. |
| [AlienVault OTX](https://otx.alienvault.com/api) | Provide `CROWDSEC_CLOUD_CTI_OTX_KEY`. |

Online sources receive only the public IP being investigated and, where
configured, their own API credential. Successful results are cached for
24 hours in memory and uncached lookups are throttled per provider. A source
match is not a ban recommendation. Provider results are not exported in feeds.
With Compose, pass only the enabled settings into the cloud service via
`environment` and mount DB-IP files read-only if used.

## Stock CrowdSec interoperability test

On an amd64 Linux Docker host with iptables and ipset support, run
`docker build -t crowdsec-cloud:dev . && bash test-interop.sh`. The test needs OpenSSL,
Python 3, and access to Docker Hub and GitHub release downloads. It runs a
pinned stock Security Engine and firewall bouncer on an isolated network,
asserts that the engine pulls both a CAPI decision and a linked blocklist over
HTTPS with its private CA, and checks the resulting firewall entries. It also
measures PAPI-driven console ban, allowlist, and unban propagation to that
firewall, failing if a change takes 10 seconds or more. The test
checks that the engine uploads a test alert. Allow up to six minutes for the
engine's normal signal upload schedule.

Use a bouncer backend that preserves CIDRs for range feeds such as DROP. In
testing, firewall bouncer v0.0.38's nftables backend reduced a downloaded
`/24` to its base address; its iptables/ipset backend preserves the range.
