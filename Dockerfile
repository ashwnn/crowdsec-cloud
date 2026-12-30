FROM --platform=$BUILDPLATFORM node:24-bookworm-slim AS frontend
WORKDIR /src/web
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
RUN corepack pnpm install --frozen-lockfile
COPY web ./
RUN corepack pnpm build

FROM --platform=$BUILDPLATFORM golang:1.27.3-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY web/assets.go ./web/assets.go
COPY --from=frontend /src/web/dist ./web/dist
ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -o /crowdsec-cloud ./cmd/crowdsec-cloud

FROM debian:bookworm-slim
LABEL org.opencontainers.image.title="Crowdsec Cloud" \
      org.opencontainers.image.description="Self-hosted CrowdSec control plane for noncommercial homelabs" \
      org.opencontainers.image.licenses="PolyForm-Noncommercial-1.0.0"
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* \
    && install -d -o 65532 -g 65532 -m 0700 /data
COPY --from=build /crowdsec-cloud /usr/local/bin/crowdsec-cloud
COPY LICENSE /usr/share/doc/crowdsec-cloud/LICENSE
USER 65532:65532
WORKDIR /data
ENTRYPOINT ["crowdsec-cloud"]
