FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS probe
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod ./
COPY cmd/avcheck ./cmd/avcheck
COPY internal/scanner ./internal/scanner
COPY internal/domain ./internal/domain
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -o /avcheck ./cmd/avcheck

# Official multi-arch image, including genuine signed seed databases.
FROM clamav/clamav-debian:1.5@sha256:85f35b3eee903dbd96c5ca250c5aa13d230d97987c0f876f7d46f001f9414239
USER root
RUN groupadd --gid 65532 safelink \
    && useradd --uid 65532 --gid 65532 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin safelink \
    && mkdir -p /run/safelink-clamd /scratch \
    && chown -R 65532:65532 /var/lib/clamav /run/safelink-clamd /scratch \
    && chmod 0700 /var/lib/clamav /run/safelink-clamd /scratch
COPY --from=probe /avcheck /usr/local/bin/avcheck
COPY deploy/antivirus/clamd.conf /etc/clamav/clamd.conf
COPY deploy/antivirus/freshclam.conf /etc/clamav/freshclam.conf
COPY --chmod=0755 deploy/antivirus/start.sh /usr/local/bin/safelink-antivirus
USER 65532:65532
HEALTHCHECK --interval=30s --timeout=5s --start-period=180s --retries=3 CMD ["/usr/local/bin/avcheck"]
ENTRYPOINT ["/usr/local/bin/safelink-antivirus"]
CMD []
