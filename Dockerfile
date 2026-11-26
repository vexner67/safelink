FROM golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /safelink ./cmd/safelink \
    && mkdir -m 0700 /data && chown 65532:65532 /data

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS runtime
RUN apk add --no-cache ca-certificates
COPY --from=build /safelink /usr/local/bin/safelink
COPY --from=build --chown=65532:65532 /data /data
USER 65532:65532
ENV SAFELINK_ADDR=0.0.0.0:8080 SAFELINK_DATA_DIR=/data
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/safelink"]

FROM runtime AS scanner
USER root
RUN apk add --no-cache clamav
USER 65532:65532
ENV SAFELINK_CLAMSCAN=/usr/bin/clamscan

FROM runtime AS final
