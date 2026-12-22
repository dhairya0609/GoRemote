// GoRemote Playground: write Go in the browser, run it on the server, safely.
//
// This is the public demo of GoRemote. The original system ran a Docker
// container per user behind nginx with two execution servers (Go and Rust)
// and MongoDB; free hosting cannot start containers, so the playground keeps
// the same pipeline (safety check, queue, worker, isolated run) inside one
// container and sandboxes each run as an unprivileged process instead.
package main

import (
	"context"
	"embed"
	"encoding/json"
	"go/format"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed web
var webFS embed.FS

const maxBodyBytes = 128 << 10

func main() {
	workers, _ := strconv.Atoi(envOr("PLAYGROUND_WORKERS", "2"))
	if workers < 1 {
		workers = 1
	}
	r, err := newRunner(workers)
	if err != nil {
		log.Fatal(err)
	}
	perMin, _ := strconv.Atoi(envOr("PLAYGROUND_RUNS_PER_MINUTE", "12"))
	if perMin < 1 {
		perMin = 12
	}
	limiter := newLimiter(perMin, time.Minute)

	mux := http.NewServeMux()
	static, _ := fs.Sub(webFS, "web")
	mux.Handle("GET /", cacheStatic(http.FileServer(http.FS(static))))

	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	mux.HandleFunc("GET /api/info", func(w http.ResponseWriter, _ *http.Request) {
		allowed := make([]string, 0, len(allowedImports))
		for p := range allowedImports {
			allowed = append(allowed, p)
		}
		sort.Strings(allowed)
		writeJSON(w, http.StatusOK, map[string]any{
			"workers":        workers,
			"waiting":        r.pool.wait.Load(),
			"allowedImports": allowed,
			"limits": map[string]any{
				"runSeconds": runTimeout.Seconds(), "cpuSeconds": runCPUSeconds,
				"memoryMB": runMemoryBytes >> 20, "outputKB": maxOutputBytes >> 10,
				"sourceKB": maxSourceBytes >> 10, "runsPerMinute": limiter.max,
			},
		})
	})

	mux.HandleFunc("POST /api/check", func(w http.ResponseWriter, req *http.Request) {
		code, ok := readCode(w, req)
		if !ok {
			return
		}
		writeJSON(w, http.StatusOK, checkSource(code))
	})

	mux.HandleFunc("POST /api/format", func(w http.ResponseWriter, req *http.Request) {
		code, ok := readCode(w, req)
		if !ok {
			return
		}
		out, err := format.Source([]byte(code))
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"code": string(out)})
	})

	mux.HandleFunc("POST /api/run", func(w http.ResponseWriter, req *http.Request) {
		if !limiter.allow(clientIP(req)) {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{
				"error": "Too many runs from your network. Wait a minute and try again.",
			})
			return
		}
		code, ok := readCode(w, req)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(req.Context(), 45*time.Second)
		defer cancel()
		res := r.run(ctx, code)
		log.Printf("run ip=%s worker=%s stage=%s exit=%d build=%dms run=%dms timeout=%v blocked=%v",
			clientIP(req), res.Worker, res.Stage, res.ExitCode, res.BuildMs, res.RunMs, res.TimedOut, !res.Check.OK)
		writeJSON(w, http.StatusOK, res)
	})

	addr := ":" + envOr("PORT", "8080")
	srv := &http.Server{Addr: addr, Handler: securityHeaders(mux), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		stop := make(chan os.Signal, 1)
		signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
		<-stop
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()
	log.Printf("GoRemote Playground on %s with %d workers", addr, workers)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

func readCode(w http.ResponseWriter, req *http.Request) (string, bool) {
	req.Body = http.MaxBytesReader(w, req.Body, maxBodyBytes)
	var body struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "send JSON like {\"code\": \"package main ...\"}"})
		return "", false
	}
	return body.Code, true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func clientIP(req *http.Request) string {
	if fwd := req.Header.Get("X-Forwarded-For"); fwd != "" {
		return strings.TrimSpace(strings.Split(fwd, ",")[0])
	}
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		return req.RemoteAddr
	}
	return host
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		next.ServeHTTP(w, req)
	})
}

func cacheStatic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		// The editor bundle is large and rarely changes; everything else is
		// small, so browsers recheck it on every visit.
		if strings.HasSuffix(req.URL.Path, "/cm.js") {
			w.Header().Set("Cache-Control", "public, max-age=86400")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		next.ServeHTTP(w, req)
	})
}

// limiter allows `max` runs per IP per window.
type limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	hits   map[string][]time.Time
}

func newLimiter(max int, window time.Duration) *limiter {
	l := &limiter{max: max, window: window, hits: map[string][]time.Time{}}
	go func() {
		for range time.Tick(window) {
			l.mu.Lock()
			cut := time.Now().Add(-window)
			for ip, ts := range l.hits {
				if len(ts) == 0 || ts[len(ts)-1].Before(cut) {
					delete(l.hits, ip)
				}
			}
			l.mu.Unlock()
		}
	}()
	return l
}

func (l *limiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cut := time.Now().Add(-l.window)
	ts := l.hits[ip]
	i := 0
	for i < len(ts) && ts[i].Before(cut) {
		i++
	}
	ts = ts[i:]
	if len(ts) >= l.max {
		l.hits[ip] = ts
		return false
	}
	l.hits[ip] = append(ts, time.Now())
	return true
}
