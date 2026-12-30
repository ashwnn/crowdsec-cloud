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
