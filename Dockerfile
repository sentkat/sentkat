# Sentkat server image.
#   docker build -t sentkat .

FROM golang:1.27.4-alpine3.24 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY migrations ./migrations
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/sentkat ./cmd/sentkat

FROM alpine:3.24.4
# apk upgrade: security fixes released after the base image was built.
# tzdata: show times in emails in the recipient's time zone. ca-certificates: outbound HTTPS calls.
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates tzdata && adduser -D -u 10001 sentkat \
    && mkdir -p /var/lib/sentkat/geoip && chown -R sentkat /var/lib/sentkat
COPY --from=build /out/sentkat /usr/local/bin/sentkat
USER sentkat
EXPOSE 8080
CMD ["sentkat"]
