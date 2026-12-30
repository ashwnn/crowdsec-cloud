# Contributing to crowdsec-cloud

Bug reports, documentation improvements and patches for personal deployments
are welcome. Read the [noncommercial license](LICENSE) before contributing.
Submit only work you have the right to distribute under those terms. For a
security issue, use the [private reporting instructions](SECURITY.md).

## Run a development build

Use a disposable local installation, not your live fleet. Compose pulls the
published image by default. To test your checkout instead, run these commands
from a fresh clone:

```sh
umask 077
cp -n .env.example .env
echo 'CROWDSEC_CLOUD_IMAGE=crowdsec-cloud:dev' >> .env
docker build -t crowdsec-cloud:dev .
```

Set the bootstrap password in `.env` as in the [quickstart](README.md#homelab-quickstart),
then run `docker compose up -d --wait --pull never`. Repeat the build and
`up` commands after source changes.

For a native build, install the Go version in `go.mod` and Node.js 24 with Corepack. Use
the pinned pnpm version from `web/package.json`. Run from the repository root:

```sh
(
  cd web &&
  corepack pnpm install --frozen-lockfile &&
  corepack pnpm typecheck &&
  corepack pnpm lint &&
  corepack pnpm test &&
  corepack pnpm build
)
go test ./...
go vet ./...
go build ./cmd/crowdsec-cloud
docker compose config --quiet
```

The Go binary embeds `web/dist`. Rebuild the frontend **before** recompiling
Go after UI changes. Generated bundles and the local database stay out of Git.
To start a disposable console in Bash:

```sh
umask 077
read -rsp 'New admin password (16–72 bytes): ' CROWDSEC_CLOUD_CONSOLE_PASSWORD
echo
CROWDSEC_CLOUD_CONSOLE_PASSWORD="$CROWDSEC_CLOUD_CONSOLE_PASSWORD" ./crowdsec-cloud serve --console --db dev.db
unset CROWDSEC_CLOUD_CONSOLE_PASSWORD
```

Open `http://127.0.0.1:8080/console/` as `admin`. The binary does not read
Compose's `.env`. Supply the password only on first start. Stop with Ctrl+C.

## Send a change

1. Check existing issues. Describe the problem and how to reproduce it using
   synthetic data. Discuss protocol or storage changes before implementation.
2. Branch from `main`. Keep each change focused and include a regression test.
   Format Go with `gofmt`. Validate browser API responses with the existing
   Zod schemas. Keep external services opt-in and browser assets local.
3. Run the checks above. For UI changes, check desktop and mobile, keyboard
   navigation, dark mode and reduced motion. For engine or bouncer changes,
   run the [stock interoperability test](README.md#stock-crowdsec-interoperability-test)
   on a disposable Linux Docker host.
4. Open a pull request explaining the change, checks run and any compatibility
   or upgrade implications. Use a descriptive title such as
   `fix(console): preserve alert filters on return`. Never include real alerts,
   credentials, databases, notification URLs or backups.
