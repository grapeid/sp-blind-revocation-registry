# syntax=docker/dockerfile:1.7
#
# The registry serves plain HTTP on PORT; put a TLS-terminating proxy in front
# of it. Its database and service identity live in BRR_DATA_DIR (/data), so
# mount a persistent volume there: losing it loses the service's identity.

# Base images are named in full and pinned by digest, so any builder (Docker, or Podman with no
# short-name search) pulls the same bytes. Move a digest on purpose, never by a tag moving.
FROM docker.io/library/golang:1.26-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS build
RUN apk add --no-cache git ca-certificates
WORKDIR /src
ENV CGO_ENABLED=0 GOOS=linux GOTOOLCHAIN=auto
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go build -trimpath -ldflags="-s -w" -o /out/brr ./cmd/brr

FROM docker.io/library/alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab AS runtime
RUN apk add --no-cache ca-certificates su-exec && adduser -D -u 10001 brr
COPY --from=build /out/brr /usr/local/bin/brr
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
# A platform volume is usually owned by root, so the entrypoint starts as root,
# hands the data directory to the brr user, and drops to that user before the
# registry runs.
ENV BRR_DATA_DIR=/data PORT=8093
EXPOSE 8093
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
