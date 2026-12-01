// Package github is a small GitHub REST client that authenticates as a GitHub App installation.
package github

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	tokenRefreshMargin = 5 * time.Minute
	minWriteInterval   = time.Second
	maxRetryWait       = 60 * time.Second
	maxResponseBytes   = 16 << 20
)

// ErrKey is returned when the private key can't be used.
var ErrKey = errors.New("invalid private key")

// APIError is a non-2xx GitHub response.
type APIError struct {
	Status  int
	Message string
	Path    string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("github %s: %d %s", e.Path, e.Status, e.Message)
}

// IsStatus reports whether err is an APIError with the given status.
func IsStatus(err error, status int) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Status == status
}

// Client calls the GitHub API as one installation of a GitHub App.
type Client struct {
	base  string
	appID int64
	key   *rsa.PrivateKey
	owner string
	http  *http.Client
	now   func() time.Time

	mu        sync.Mutex
	installID int64
	token     string
	expires   time.Time

	writeMu   sync.Mutex
	lastWrite time.Time
}

// NewClient parses the PEM key and returns a client for the app's installation on owner.
func NewClient(baseURL string, appID int64, pemKey, owner string) (*Client, error) {
	key, err := parseKey(pemKey)
	if err != nil {
		return nil, err
	}
	return &Client{
		base:  strings.TrimRight(baseURL, "/"),
		appID: appID,
		key:   key,
		owner: owner,
		http:  &http.Client{Timeout: 30 * time.Second},
		now:   time.Now,
	}, nil
}

func parseKey(pemKey string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemKey))
	if block == nil {
		return nil, fmt.Errorf("%w: no PEM block", ErrKey)
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKey, err)
	}
	k, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%w: not an RSA key", ErrKey)
	}
	return k, nil
}

func (c *Client) appJWT() (string, error) {
	now := c.now()
	enc := base64.RawURLEncoding
	header := enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claims, err := json.Marshal(map[string]any{
		"iat": now.Add(-time.Minute).Unix(),
		"exp": now.Add(9 * time.Minute).Unix(),
		"iss": c.appID,
	})
	if err != nil {
		return "", fmt.Errorf("encode claims: %w", err)
	}
	signing := header + "." + enc.EncodeToString(claims)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, c.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", fmt.Errorf("sign: %w", err)
	}
	return signing + "." + enc.EncodeToString(sig), nil
}

func (c *Client) installationToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && c.now().Add(tokenRefreshMargin).Before(c.expires) {
		return c.token, nil
	}
	jwt, err := c.appJWT()
	if err != nil {
		return "", err
	}
	if c.installID == 0 {
		var inst struct {
			ID int64 `json:"id"`
		}
		if err := c.do(ctx, jwt, http.MethodGet, "/users/"+url.PathEscape(c.owner)+"/installation", nil, &inst); err != nil {
			return "", fmt.Errorf("find installation: %w", err)
		}
		c.installID = inst.ID
	}
	var tok struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	path := "/app/installations/" + strconv.FormatInt(c.installID, 10) + "/access_tokens"
	if err := c.do(ctx, jwt, http.MethodPost, path, nil, &tok); err != nil {
		return "", fmt.Errorf("create installation token: %w", err)
	}
	c.token, c.expires = tok.Token, tok.ExpiresAt
	return c.token, nil
}

// Do sends an authenticated request. in is JSON-encoded when non-nil and out is decoded into when non-nil.
func (c *Client) Do(ctx context.Context, method, path string, in, out any) error {
	tok, err := c.installationToken(ctx)
	if err != nil {
		return err
	}
	if method != http.MethodGet && method != http.MethodHead {
		if err := c.waitWrite(ctx); err != nil {
			return err
		}
	}
	return c.do(ctx, tok, method, path, in, out)
}

func (c *Client) waitWrite(ctx context.Context) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if wait := minWriteInterval - c.now().Sub(c.lastWrite); wait > 0 {
		if err := sleep(ctx, wait); err != nil {
			return err
		}
	}
	c.lastWrite = c.now()
	return nil
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return fmt.Errorf("wait: %w", ctx.Err())
	case <-t.C:
		return nil
	}
}

func (c *Client) do(ctx context.Context, token, method, path string, in, out any) error {
	var payload []byte
	if in != nil {
		var err error
		if payload, err = json.Marshal(in); err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
	}
	for attempt := 0; ; attempt++ {
		var body io.Reader
		if payload != nil {
			body = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
		if err != nil {
			return fmt.Errorf("build request: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		req.Header.Set("User-Agent", "repo-guard")
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := c.http.Do(req)
		if err != nil {
			return fmt.Errorf("%s %s: %w", method, path, err)
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
		_ = resp.Body.Close()
		if err != nil {
			return fmt.Errorf("read %s: %w", path, err)
		}
		if wait, ok := retryAfter(resp); ok && attempt == 0 {
			if err := sleep(ctx, wait); err != nil {
				return err
			}
			continue
		}
		if resp.StatusCode >= http.StatusMultipleChoices {
			var msg struct {
				Message string `json:"message"`
			}
			_ = json.Unmarshal(raw, &msg)
			return &APIError{Status: resp.StatusCode, Message: msg.Message, Path: method + " " + path}
		}
		if out != nil && len(raw) > 0 {
			if err := json.Unmarshal(raw, out); err != nil {
				return fmt.Errorf("decode %s: %w", path, err)
			}
		}
		return nil
	}
}

func retryAfter(resp *http.Response) (time.Duration, bool) {
	if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode != http.StatusForbidden {
		return 0, false
	}
	secs, err := strconv.Atoi(resp.Header.Get("Retry-After"))
	if err != nil || secs < 0 {
		return 0, false
	}
	wait := time.Duration(secs) * time.Second
	if wait > maxRetryWait {
		wait = maxRetryWait
	}
	return wait, true
}
