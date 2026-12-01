package server_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/USA-RedDragon/repo-guard/internal/config"
	"github.com/USA-RedDragon/repo-guard/internal/github"
	"github.com/USA-RedDragon/repo-guard/internal/guard"
	"github.com/USA-RedDragon/repo-guard/internal/server"
)

const secret = "s3cret"

type recorder struct {
	seen chan string
}

func (r *recorder) InstallationRepos(context.Context) ([]github.Repo, error) { return nil, nil }
func (r *recorder) Repo(_ context.Context, n string) (github.Repo, error) {
	r.seen <- n
	return github.Repo{FullName: n, Private: true}, nil
}
func (*recorder) UpdateRepo(context.Context, string, map[string]any) error { return nil }
func (*recorder) ForkApproval(context.Context, string) (string, error)     { return "", nil }
func (*recorder) SetForkApproval(context.Context, string, string) error    { return nil }
func (*recorder) Rulesets(context.Context, string) ([]github.Ruleset, error) {
	return nil, nil
}
func (*recorder) CreateRuleset(context.Context, string, github.Ruleset) error { return nil }
func (*recorder) BranchProtected(context.Context, string, string) (bool, error) {
	return false, nil
}

func sign(body string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(body))
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

func start(t *testing.T) (*httptest.Server, *recorder) {
	t.Helper()
	rec := &recorder{seen: make(chan string, 16)}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	g := guard.New(rec, config.Policy{ForkApproval: config.ForkApprovalAllExternal}, true, log)
	s := server.New(g, "Alice", secret, "127.0.0.1", 0, 0, 2, log)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = s.RunWorkers(ctx)
	}()
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(func() {
		ts.Close()
		cancel()
		<-done
	})
	return ts, rec
}

func post(t *testing.T, ts *httptest.Server, event, body, sig string) int {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+"/webhook", bytes.NewBufferString(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-GitHub-Event", event)
	req.Header.Set("X-Hub-Signature-256", sig)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func expect(t *testing.T, rec *recorder, want string) {
	t.Helper()
	select {
	case got := <-rec.seen:
		if got != want {
			t.Fatalf("reconciled %q, want %q", got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("%q was never reconciled", want)
	}
}

func expectNone(t *testing.T, rec *recorder) {
	t.Helper()
	select {
	case got := <-rec.seen:
		t.Fatalf("unexpected reconcile of %q", got)
	case <-time.After(300 * time.Millisecond):
	}
}

func TestWebhook(t *testing.T) {
	t.Parallel()
	ts, rec := start(t)

	created := `{"action":"created","repository":{"full_name":"alice/new"}}`
	if got := post(t, ts, "repository", created, sign(created)); got != http.StatusAccepted {
		t.Fatalf("created status = %d", got)
	}
	expect(t, rec, "alice/new")

	if got := post(t, ts, "repository", created, "sha256=00"); got != http.StatusUnauthorized {
		t.Errorf("bad signature status = %d", got)
	}
	if got := post(t, ts, "repository", created, ""); got != http.StatusUnauthorized {
		t.Errorf("missing signature status = %d", got)
	}
	expectNone(t, rec)

	other := `{"action":"created","repository":{"full_name":"mallory/x"}}`
	post(t, ts, "repository", other, sign(other))
	expectNone(t, rec)

	del := `{"action":"deleted","repository":{"full_name":"alice/gone"}}`
	post(t, ts, "repository", del, sign(del))
	expectNone(t, rec)

	added := `{"action":"added","repositories_added":[{"full_name":"alice/one"},{"full_name":"alice/two"}]}`
	if got := post(t, ts, "installation_repositories", added, sign(added)); got != http.StatusAccepted {
		t.Fatalf("added status = %d", got)
	}
	got := map[string]bool{}
	for range 2 {
		select {
		case n := <-rec.seen:
			got[n] = true
		case <-time.After(5 * time.Second):
			t.Fatal("timed out")
		}
	}
	if !got["alice/one"] || !got["alice/two"] {
		t.Errorf("reconciled %v", got)
	}

	ping := `{"zen":"hi"}`
	if got := post(t, ts, "ping", ping, sign(ping)); got != http.StatusOK {
		t.Errorf("ping status = %d", got)
	}
}
