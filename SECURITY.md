# Security

## Report a vulnerability

Do not open a public issue or pull request for a suspected vulnerability.
Use [GitHub private vulnerability reporting](https://github.com/ashwnn/crowdsec-cloud/security/advisories/new)
if available. Otherwise, ask [the maintainer](https://github.com/ashwnn)
for a private contact channel without posting the details.

Include the affected revision, deployment type, relevant settings, impact
and minimal steps to reproduce with synthetic data. Remove tokens, cookies,
passkeys, signed URLs, private hostnames, real IPs and alert context. Never
upload `.env`, the SQLite database, a backup or an engine credentials file.

This is an independent homelab project. Check `main` for fixes; there are
no separately maintained release branches. Report issues in the upstream
Security Engine or bouncers to their respective maintainers.

## Deployment checklist

- Keep the HTTP listener private. Use [HTTPS](README.md#public-https) for
  remote access, match the public origin exactly and limit requests at the proxy.
- Provision only trusted engines. Keep registration disabled unless required.
  Give viewers read-only access, and enable a second factor for administrators.
- Protect the state volume and backups like credentials. Remove the bootstrap
  password after setup. Rotate any credentials or delivery URLs exposed in logs.
- Review feed terms and alert retention. Enable only the context keys you need.
  Online intelligence lookups and notifications can send data off the host.
