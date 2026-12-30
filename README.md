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
