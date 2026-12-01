// Package server receives GitHub webhooks and runs the periodic sweep.
package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/USA-RedDragon/repo-guard/internal/guard"
)

const (
	maxBody       = 5 << 20
	queueSize     = 1024
	readTimeout   = 15 * time.Second
	shutdownGrace = 10 * time.Second
	signaturePref = "sha256="
)

// Server runs the webhook listener, the reconcile queue and the periodic sweep.
type Server struct {
	guard       *guard.Guard
	owner       string
	secret      []byte
	addr        string
	interval    time.Duration
	concurrency int
	log         *slog.Logger

	mu      sync.Mutex
	pending map[string]struct{}
	queue   chan string
	http    *http.Server
}

// New returns a Server.
func New(g *guard.Guard, owner, secret, host string, port uint16, interval time.Duration, concurrency int, log *slog.Logger) *Server {
	s := &Server{
		guard:       g,
		owner:       strings.ToLower(owner),
		secret:      []byte(secret),
		addr:        net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(int(port))),
		interval:    interval,
		concurrency: concurrency,
		log:         log,
		pending:     map[string]struct{}{},
		queue:       make(chan string, queueSize),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /webhook", s.handleWebhook)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	s.http = &http.Server{Addr: s.addr, Handler: mux, ReadHeaderTimeout: readTimeout, ReadTimeout: readTimeout}
	return s
}

// Handler is the HTTP handler, for tests.
func (s *Server) Handler() http.Handler { return s.http.Handler }

// RunWorkers processes the reconcile queue and runs the periodic sweep until ctx is done.
func (s *Server) RunWorkers(ctx context.Context) error {
	var wg sync.WaitGroup
	for range s.concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.worker(ctx)
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.sweepLoop(ctx)
	}()
	wg.Wait()
	return nil
}

// Run serves the webhook listener and runs the workers until ctx is done.
func (s *Server) Run(ctx context.Context) error {
	workers := make(chan error, 1)
	go func() { workers <- s.RunWorkers(ctx) }()

	errCh := make(chan error, 1)
	go func() { errCh <- s.http.ListenAndServe() }()
	s.log.Info("listening", "addr", s.addr)

	var err error
	select {
	case <-ctx.Done():
	case err = <-errCh:
	}
	shutCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownGrace)
	defer cancel()
	if shutErr := s.http.Shutdown(shutCtx); shutErr != nil && err == nil {
		err = shutErr
	}
	<-workers
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *Server) worker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case name := <-s.queue:
			s.mu.Lock()
			delete(s.pending, name)
			s.mu.Unlock()
			s.guard.Log(s.guard.Reconcile(ctx, name))
		}
	}
}

func (s *Server) sweepLoop(ctx context.Context) {
	s.sweep(ctx)
	if s.interval <= 0 {
		return
	}
	t := time.NewTicker(s.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.sweep(ctx)
		}
	}
}

func (s *Server) sweep(ctx context.Context) {
	sum, err := s.guard.Sweep(ctx, s.concurrency)
	if err != nil {
		s.log.Error("sweep failed", "error", err)
		return
	}
	s.log.Info("sweep finished", "checked", sum.Checked, "changed", sum.Changed, "skipped", sum.Skipped, "failed", sum.Failed)
}

func (s *Server) enqueue(fullName string) {
	if owner, _, ok := strings.Cut(fullName, "/"); !ok || strings.ToLower(owner) != s.owner {
		return
	}
	s.mu.Lock()
	if _, dup := s.pending[fullName]; dup {
		s.mu.Unlock()
		return
	}
	s.pending[fullName] = struct{}{}
	s.mu.Unlock()
	select {
	case s.queue <- fullName:
	default:
		s.mu.Lock()
		delete(s.pending, fullName)
		s.mu.Unlock()
		s.log.Warn("queue full, leaving repo to the next sweep", "repo", fullName)
	}
}

func (s *Server) validSignature(body []byte, header string) bool {
	sig, ok := strings.CutPrefix(header, signaturePref)
	if !ok {
		return false
	}
	got, err := hex.DecodeString(sig)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, s.secret)
	mac.Write(body)
	return hmac.Equal(got, mac.Sum(nil))
}

type payload struct {
	Action     string `json:"action"`
	Repository struct {
		FullName string `json:"full_name"`
	} `json:"repository"`
	Added []struct {
		FullName string `json:"full_name"`
	} `json:"repositories_added"`
}

func (s *Server) handleWebhook(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	if !s.validSignature(body, r.Header.Get("X-Hub-Signature-256")) {
		http.Error(w, "bad signature", http.StatusUnauthorized)
		return
	}
	event := r.Header.Get("X-GitHub-Event")
	if event == "ping" {
		w.WriteHeader(http.StatusOK)
		return
	}
	var p payload
	if err := json.Unmarshal(body, &p); err != nil {
		http.Error(w, "bad payload", http.StatusBadRequest)
		return
	}
	s.log.Debug("webhook", "event", event, "action", p.Action, "repo", p.Repository.FullName, "delivery", r.Header.Get("X-GitHub-Delivery"))
	switch event {
	case "repository":
		switch p.Action {
		case "deleted", "archived", "privatized":
		default:
			s.enqueue(p.Repository.FullName)
		}
	case "installation_repositories":
		for _, a := range p.Added {
			s.enqueue(a.FullName)
		}
	}
	w.WriteHeader(http.StatusAccepted)
}
