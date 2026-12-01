package github_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/USA-RedDragon/repo-guard/internal/github"
)

func TestClientAuthFlow(t *testing.T) {
	t.Parallel()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))

	var tokens, retries atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("GET /users/alice/installation", func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), ".")
		if len(parts) != 3 {
			http.Error(w, "no jwt", http.StatusUnauthorized)
			return
		}
		sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
		sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, sum[:], sig); err != nil {
			http.Error(w, "bad signature", http.StatusUnauthorized)
			return
		}
		claims, _ := base64.RawURLEncoding.DecodeString(parts[1])
		var c struct {
			Iss int64 `json:"iss"`
		}
		_ = json.Unmarshal(claims, &c)
		if c.Iss != 42 {
			http.Error(w, "bad iss", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"id":7}`))
	})
	mux.HandleFunc("POST /app/installations/7/access_tokens", func(w http.ResponseWriter, _ *http.Request) {
		tokens.Add(1)
		_, _ = w.Write([]byte(`{"token":"tok","expires_at":"2099-01-01T00:00:00Z"}`))
	})
	mux.HandleFunc("GET /repos/alice/x", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "bad token", http.StatusUnauthorized)
			return
		}
		if retries.Add(1) == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`{"full_name":"alice/x","allow_squash_merge":true}`))
	})
	mux.HandleFunc("GET /repos/alice/nope/branches/main/protection", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message":"Branch not protected"}`))
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	c, err := github.NewClient(ts.URL, 42, pemKey, "alice")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for range 2 {
		r, err := c.Repo(ctx, "alice/x")
		if err != nil {
			t.Fatal(err)
		}
		if r.FullName != "alice/x" || !r.AllowSquashMerge {
			t.Errorf("repo = %+v", r)
		}
	}
	if tokens.Load() != 1 {
		t.Errorf("installation token requested %d times, want 1", tokens.Load())
	}
	if retries.Load() != 3 {
		t.Errorf("requests = %d, want 3 (one retried after Retry-After)", retries.Load())
	}
	protected, err := c.BranchProtected(ctx, "alice/nope", "main")
	if err != nil || protected {
		t.Errorf("BranchProtected = %v, %v", protected, err)
	}
	if _, err := c.Repo(ctx, "alice/missing"); !github.IsStatus(err, http.StatusNotFound) {
		t.Errorf("err = %v, want a 404 APIError", err)
	}
}

func TestBadKey(t *testing.T) {
	t.Parallel()
	if _, err := github.NewClient("http://x", 1, "not pem", "alice"); err == nil {
		t.Fatal("expected an error")
	}
}
