# GoRemote Playground

The public, try-it-yourself version of GoRemote: write Go in the browser, press Run, and watch the program go through the same pipeline as the full system.

1. **Safety check.** The program is parsed into a Go syntax tree (`go/parser`). Every import must be on an allowlist of standard-library packages that can't reach files, the network, other processes or raw memory (`os`, `os/exec`, `net`, `syscall`, `unsafe` and friends are rejected with a reason). cgo and directives like `//go:linkname` are rejected too. See [`check.go`](check.go).
2. **Queue.** A fixed pool of workers (two by default) takes runs in turn; a third run waits for a free worker. See [`run.go`](run.go).
3. **Build.** `go build` runs offline (`GOPROXY=off`, `CGO_ENABLED=0`) with a build cache that the Docker image warms with every allowed package, so a build takes about 0.2 s.
4. **Run.** The binary runs as an unprivileged `runner` user in its own process group, wrapped in `prlimit`: 3 s of CPU, 256 MB of memory, 128 open files, 64 MB files, no core dumps. It is killed after 5 s of wall time, and output is capped at 64 KB. See [`sandbox_linux.go`](sandbox_linux.go).

The server also rate-limits runs per IP (12 a minute by default) and caps programs at 64 KB.

## How it differs from the full system

| | GoRemote (original) | Playground |
|---|---|---|
| Isolation | A Docker container per user | A locked-down process per run (free hosting can't start containers) |
| Safety check | Ontology service (Python, OWL rules) | Syntax-tree allowlist inside the Go server |
| Load spreading | nginx round-robin over a Go and a Rust server | A worker pool inside one server |
| Storage | MongoDB | The browser's local storage |

## Run it locally

```sh
cd playground
go run .            # http://localhost:8080 (no sandbox limits on Windows or macOS)
```

On Linux, run it as root to get the `runner` user and limits, or use the Docker image:

```sh
docker build -t goremote-playground playground
docker run --rm -p 8080:8080 goremote-playground
```

Settings (environment variables): `PORT` (8080), `PLAYGROUND_WORKERS` (2), `PLAYGROUND_RUNS_PER_MINUTE` (12), `PLAYGROUND_GOCACHE`.

## Deploy

`render.yaml` at the repository root deploys this folder as a free Render web service (Docker).

The editor is CodeMirror 6, bundled into `web/cm.js` with esbuild so the page has no runtime CDN dependency.
