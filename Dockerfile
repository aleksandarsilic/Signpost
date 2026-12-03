# syntax=docker/dockerfile:1

FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/signpost ./cmd/signpost

FROM alpine:3.22
RUN apk add --no-cache ca-certificates \
    && addgroup -S -g 10001 signpost \
    && adduser -S -u 10001 -G signpost signpost \
    && mkdir -p /data \
    && chown signpost:signpost /data
COPY --from=build /out/signpost /usr/local/bin/signpost
USER signpost
WORKDIR /data
ENV SIGNPOST_ADDR=:8080 \
    SIGNPOST_DB=/data/signpost.db
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
    CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null || exit 1
ENTRYPOINT ["signpost"]
