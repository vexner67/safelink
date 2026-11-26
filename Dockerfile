FROM golang:1.27.4-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /safelink ./cmd/safelink \
    && mkdir -m 0700 /data && chown 65532:65532 /data

FROM alpine:3.24 AS runtime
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
