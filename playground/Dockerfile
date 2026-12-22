# GoRemote Playground: one container that serves the page and runs programs.
FROM golang:1.23-bookworm AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
COPY web ./web
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/playground .

FROM golang:1.23-bookworm
# Programs are built and run as this unprivileged user, never as root.
RUN groupadd -g 10001 runner && useradd -u 10001 -g runner -M -d /nonexistent -s /usr/sbin/nologin runner
ENV PLAYGROUND_GOCACHE=/var/cache/goremote GOTOOLCHAIN=local GOTELEMETRY=off PLAYGROUND_WORKERS=2
RUN mkdir -p "$PLAYGROUND_GOCACHE" && chown runner:runner "$PLAYGROUND_GOCACHE"
# Warm the build cache with every allowed package so first runs are fast.
COPY warm /warm
RUN chown -R runner:runner /warm && cd /warm && \
    su runner -s /bin/sh -c "HOME=/tmp GOCACHE=$PLAYGROUND_GOCACHE GOPROXY=off GOFLAGS=-mod=mod CGO_ENABLED=0 go build -trimpath -o /tmp/warm-bin ." && \
    rm -rf /warm /tmp/warm-bin
COPY --from=build /out/playground /usr/local/bin/playground
EXPOSE 8080
CMD ["playground"]
