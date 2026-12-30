# crowdsec-cloud
Self-hosted, open-source control plane for CrowdSec: private CAPI, alert correlation, IP reputation, blocklists and fleet console.

This project does not replace the CrowdSec Security Engine, LAPI, or bouncers.
An unmodified engine can use the private CAPI while bouncers keep using its LAPI.
The deployment is a single trust domain; do not expose watcher registration to the public internet.

## Homelab quickstart

Docker Compose v2 builds from the checkout. Before the first start, create a
local `.env` (mode 0600) with a unique admin password of 16–72 bytes:

```dotenv
CROWDSEC_CLOUD_CONSOLE_PASSWORD='replace-with-a-long-unique-password'
```

```sh
docker compose up -d
docker compose ps
```

Visit `http://127.0.0.1:8080/console/` and sign in as `admin`. The bootstrap
password is only read to create the first administrator. After verifying sign-in,
remove it from `.env` and recreate the container with `docker compose up -d`.
Changing the environment does not reset the account. Back up the `state` volume;
`docker compose down -v` deletes it.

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

```sh
umask 077
docker compose exec -T cloud crowdsec-cloud provision --machine edge-01 \
  --public-url https://crowdsec.example.net/ > online_api_credentials.yaml
```

Place the generated YAML at the engine's `api.server.online_client.credentials_path`.
Ensure the public origin actually routes to the configured listener, and install the CA
in the engine's OS or container trust store if using a private CA. Restart the
engine. Bouncers still point at the engine's LAPI. Upstream `cscli capi register` targets the hosted API;
use the provisioning command above. HTTP registration is disabled unless
`CROWDSEC_CLOUD_REGISTRATION_TOKEN` is set and supplied as a bearer token.
The SQLite file contains sensitive state and must be backed up and protected.

## Private CAPI v3

| Endpoint | Purpose |
| --- | --- |
| `POST /v3/watchers`, `POST /v3/watchers/login` | Gated registration and machine authentication. |
| `POST /v3/signals` | Accept gzip or JSON (6 MiB decoded, 200 signals); retain normalized source, scenario, reporting agent, receipt time and optional country code/ASN from the watcher. Ignore coordinates, alert context and raw events. |
| `POST /v3/metrics/`, `POST /v3/usage-metrics` | Keep the latest report of each kind per authenticated watcher. |
| `GET /v3/decisions/stream` | Startup snapshot or per-machine delta, respecting community and additional pull toggles. |
| `GET /v3/lists/{list}` | Read a linked blocklist or allowlist. The stream supplies a short-lived, list-specific key; redact query strings from proxy access logs. |

Each agent needs its own machine ID. The stock polling API has no acknowledgement
for delivered additions; restart the engine for a fresh snapshot after a lost
response. Withdrawn bans are repeated until their original expiry. Linked feed
entries may persist in the LAPI until their three-hour decision TTL because the
engine does not immediately remove entries from an empty list.
Console enrollment and PAPI are not implemented.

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
expires after 24 hours and labels IPs without increasing their score or blocking
them.

## Console accounts and automation

Admin accounts manage users and tokens in **Settings**. Viewer accounts can
read the operational views but cannot change settings. Password changes
invalidate that user's sessions and automation tokens. Tokens are displayed
once and expire after 30 days. Pass them as `Authorization: Bearer …` to
`GET /api/v1/automation/status` for aggregate watcher and signal counts; they
cannot authenticate to CAPI or the browser console.
In **Security**, each user can enable a six-digit authenticator code. Save the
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

## Stock CrowdSec interoperability test

On an amd64 Linux Docker host with iptables and ipset support, run
`docker compose build && bash test-interop.sh`. The test needs OpenSSL,
Python 3, and access to Docker Hub and GitHub release downloads. It runs a
pinned stock Security Engine and firewall bouncer on an isolated network,
asserts that the engine pulls both a CAPI decision and a linked blocklist over
HTTPS with its private CA, and checks the resulting firewall entries. It also
checks that the engine uploads a test alert. Allow up to six minutes for the
engine's normal signal upload schedule.

Use a bouncer backend that preserves CIDRs for range feeds such as DROP. In
testing, firewall bouncer v0.0.38's nftables backend reduced a downloaded
`/24` to its base address; its iptables/ipset backend preserves the range.
