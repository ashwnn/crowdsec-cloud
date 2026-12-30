# crowdsec-cloud
Self-hosted, open-source control plane for CrowdSec: private CAPI, alert correlation, IP reputation, blocklists and fleet console.

This project does not replace the CrowdSec Security Engine, LAPI, or bouncers.
An unmodified engine can use the private CAPI while bouncers keep using its LAPI.
The deployment is a single trust domain; do not expose watcher registration to the public internet.

## Provision an engine

```sh
go build ./cmd/crowdsec-cloud
umask 077
./crowdsec-cloud provision --machine edge-01 --public-url https://capi.example.internal/ > online_api_credentials.yaml
./crowdsec-cloud serve --listen :8443 --public-url https://capi.example.internal/ --tls-cert server.crt --tls-key server.key
```

Place the generated YAML at the engine's `api.server.online_client.credentials_path`.
Ensure the public origin actually routes to the configured listener, and install the CA
in the engine's trust store. Upstream `cscli capi register` targets the hosted API;
use the provisioning command above. HTTP registration is disabled unless
`CROWDSEC_CLOUD_REGISTRATION_TOKEN` is set and supplied as a bearer token.
The SQLite file contains sensitive state and must be backed up and protected.

## Private CAPI v3

| Endpoint | Purpose |
| --- | --- |
| `POST /v3/watchers`, `POST /v3/watchers/login` | Gated registration and machine authentication. |
| `POST /v3/signals` | Accept gzip or JSON (6 MiB decoded, 200 signals); retain normalized source, scenario, reporting agent and receipt time. Ignore alert context and raw events. |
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

## Console and Compose

Set `CROWDSEC_CLOUD_CONSOLE_PASSWORD` to a strong, unique secret before
starting the server. Open `/console/` and sign in as `admin`. The console is
disabled without this secret. It shows recent alerts and watcher status based
on the latest metrics receipt (stale after 90 minutes).

```sh
docker compose up -d --build
umask 077
docker compose exec -T cloud crowdsec-cloud provision --machine edge-01 \
  --public-url https://capi.example.internal/ > online_api_credentials.yaml
```

Compose publishes only to 127.0.0.1. For remote watchers or browser access,
terminate HTTPS in a trusted reverse proxy and set `CROWDSEC_CLOUD_PUBLIC_URL`
to its HTTPS origin so list URLs point to the proxy. Keep the cleartext
backend private and back up the Compose `state` volume. Prefix the policy and
feed commands above with `docker compose exec -T cloud` when using Compose.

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
