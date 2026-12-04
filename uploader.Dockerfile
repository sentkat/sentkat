# Upload tool image: bundles Syft so `sentkat upload` works out of the box in CI.
# Based on alpine so it has a shell for GitLab CI's `script:`.
#
#   docker build -f uploader.Dockerfile -t ghcr.io/sentkat/uploader:0.1.0 .

FROM golang:1.27.4-alpine3.24 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/uploader ./cmd/uploader
COPY internal/uploader ./internal/uploader
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/sentkat ./cmd/uploader

FROM alpine:3.24.4 AS syft
ARG TARGETARCH
# Syft v1.57.2 (2026-11-16). Checksums copied from the official release file syft_1.57.2_checksums.txt.
ARG SYFT_VERSION=1.57.2
RUN set -eu; \
    case "${TARGETARCH:-amd64}" in \
      amd64) sum=ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b ;; \
      arm64) sum=8efe605309c98798e1ee0cffdcf8c05ca26819b4cd44c0b03650f1e963e9bdb6 ;; \
      *) echo "unsupported architecture: ${TARGETARCH}"; exit 1 ;; \
    esac; \
    f="syft_${SYFT_VERSION}_linux_${TARGETARCH:-amd64}.tar.gz"; \
    wget -q "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/${f}"; \
    echo "${sum}  ${f}" | sha256sum -c -; \
    tar xzf "${f}" syft; mv syft /syft

FROM alpine:3.24.4
# Pick up security fixes released after the base image was built (openssl, busybox, zlib, ...).
RUN apk upgrade --no-cache && adduser -D -u 10001 sentkat
COPY --from=syft /syft /usr/local/bin/syft
COPY --from=build /out/sentkat /usr/local/bin/sentkat
ENV SYFT_CHECK_FOR_APP_UPDATE=false
USER sentkat
CMD ["sentkat"]
