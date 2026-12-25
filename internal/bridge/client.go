package bridge

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/zivenyang/oiam/internal/v1"
)

type Client struct {
	auth, rp peer
	multi    func(string, string) peer
}

type peer struct {
	origin string
	client *http.Client
}

func newPeer(origin, id string, roots *x509.CertPool, pair tls.Certificate) peer {
	return peer{origin, &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    roots, Certificates: []tls.Certificate{pair},
				VerifyConnection: verifyPeer(id),
			},
			// Each call must use a currently valid certificate. No environment
			// proxies, cached TLS sessions, automatic redirects or decompression.
			DisableKeepAlives: true, DisableCompression: true,
			MaxResponseHeaderBytes: 16 << 10, MaxConnsPerHost: 32,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func retryAfter(value string) time.Duration {
	if seconds, err := strconv.ParseUint(value, 10, 32); err == nil {
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(value); err == nil {
		return max(0, time.Until(at))
	}
	return 0
}

// Do not expose URL errors, response headers or bodies to callers.
func (p peer) post(ctx context.Context, path string, body []byte, out any, names ...string) (fields, *v1.DeliveryError) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.origin+path, bytes.NewReader(body))
	if err != nil {
		return nil, &v1.DeliveryError{Permanent: true}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Request-ID", rand.Text())
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, &v1.DeliveryError{}
	}
	defer resp.Body.Close()
	if code := resp.StatusCode; code != http.StatusOK {
		return nil, &v1.DeliveryError{
			Permanent:  code < 500 && code != 429 && code != 408,
			RetryAfter: retryAfter(resp.Header.Get("Retry-After")),
		}
	}
	if !jsonHeader(resp.Header) || ((strings.HasPrefix(path, "/internal/v3/") || strings.HasPrefix(path, "/internal/m5/")) &&
		(len(resp.Header.Values("Cache-Control")) != 1 || !strings.EqualFold(resp.Header.Get("Cache-Control"), "no-store") ||
			len(resp.Header.Values("Set-Cookie")) != 0)) {
		return nil, &v1.DeliveryError{Permanent: path != eventPath}
	}
	m, err := readJSON(resp.Body, out, names...)
	if err != nil {
		return nil, &v1.DeliveryError{}
	}
	if m == nil {
		// A malformed status is not a transient failure. Do not retry into
		// a partially decoded destination. A bad event ack remains pending.
		return nil, &v1.DeliveryError{Permanent: path != eventPath}
	}
	return m, nil
}

var unavailable = errors.New("identity status unavailable")

// Only read-only status queries are retried here. Both attempts and any
// Retry-After delay share a single deadline. Return sanitized delivery errors
// intact so background reconciliation can defer or quarantine its next run.
func (c *Client) query(ctx context.Context, path string, in map[string]string, out any, names ...string) (fields, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	body, err := json.Marshal(in)
	if err != nil {
		return nil, unavailable
	}
	m, trouble := c.auth.post(ctx, prefix+path, body, out, names...)
	if trouble != nil && !trouble.Permanent {
		deadline, _ := ctx.Deadline()
		if time.Until(deadline) <= trouble.RetryAfter {
			return nil, trouble
		}
		select {
		case <-ctx.Done():
			return nil, trouble
		case <-time.After(trouble.RetryAfter):
		}
		m, trouble = c.auth.post(ctx, prefix+path, body, out, names...)
	}
	if trouble != nil {
		return nil, trouble
	}
	if !m.has("active") || ctx.Err() != nil {
		return nil, unavailable
	}
	return m, nil
}

func fresh(checkedAt, start int64) bool {
	return checkedAt >= start-v1.ClockSkewSeconds && checkedAt <= time.Now().Unix()+v1.ClockSkewSeconds
}

func (c *Client) Session(ctx context.Context, ref string) (v1.Session, error) {
	start := time.Now().Unix()
	var s v1.Session
	m, err := c.query(ctx, "session-status", map[string]string{"login_sid": ref}, &s,
		"active", "login_sid", "sub", "auth_time", "method", "expires_at", "subject_version", "checked_at")
	if err != nil || !fresh(s.CheckedAt, start) {
		return v1.Session{}, unavailable
	}
	if s.Active {
		if ref == "" || s.LoginSID != ref || !v1.ValidUUID(s.Sub) || !s.ValidTimes(time.Now().Unix()) || s.SubjectVersion <= 0 ||
			(s.Method != "local" && s.Method != "ldap" && s.Method != "unigate") {
			return v1.Session{}, unavailable
		}
	} else if m.has("login_sid", "sub", "auth_time", "method", "expires_at", "subject_version") {
		return v1.Session{}, unavailable
	}
	// Preserve the original pair for login confirmation. Access takes the
	// earlier local/authority time when reporting freshness to the RP.
	return s, nil
}

func (c *Client) Subject(ctx context.Context, sub string) (v1.Subject, error) {
	start := time.Now().Unix()
	var s v1.Subject
	m, err := c.query(ctx, "subject-status", map[string]string{"sub": sub}, &s,
		"active", "sub", "status", "subject_version", "checked_at")
	if err != nil {
		return v1.Subject{}, err
	}
	if !fresh(s.CheckedAt, start) {
		return v1.Subject{}, unavailable
	}
	if s.Active || m.has("sub", "status", "subject_version") {
		if !v1.ValidUUID(sub) || s.Sub != sub || s.SubjectVersion <= 0 ||
			(s.Active && s.Status != "active") || (!s.Active && s.Status != "suspended" && s.Status != "deleted") {
			return v1.Subject{}, unavailable
		}
	}
	s.CheckedAt = min(s.CheckedAt, time.Now().Unix())
	return s, nil
}

func (c *Client) Deliver(ctx context.Context, event v1.Event) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	body, err := json.Marshal(event)
	if err != nil || !event.Valid(false) {
		return &v1.DeliveryError{Permanent: true}
	}
	var receipt v1.Receipt
	_, trouble := c.rp.post(ctx, eventPath, body, &receipt, "event_id", "result")
	if trouble != nil {
		return trouble
	}
	if receipt.EventID != event.EventID || (receipt.Result != "applied" && receipt.Result != "stale" && receipt.Result != "duplicate") {
		return &v1.DeliveryError{}
	}
	return nil
}
