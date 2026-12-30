package renewalinfo

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	defaultUserAgent = "renewalinfo (+https://github.com/yilmazmurad/renewalinfo)"
	maxBodyBytes     = 1 << 20
)

var defaultHTTPClient = &http.Client{Timeout: 30 * time.Second}

// Client fetches ACME directory and renewalInfo resources.
// A zero Client uses safe defaults.
type Client struct {
	HTTPClient *http.Client
	UserAgent  string
	Now        func() time.Time
}

// Problem is an ACME / RFC 7807 problem document.
type Problem struct {
	Type   string `json:"type"`
	Detail string `json:"detail"`
	Status int    `json:"status"`
}

// HTTPError is a non-success response from an ACME or renewalInfo endpoint.
type HTTPError struct {
	StatusCode int
	Problem    *Problem
	Body       string
}

func (e *HTTPError) Error() string {
	if e == nil {
		return "renewalinfo: HTTP error"
	}
	if e.Problem != nil && e.Problem.Detail != "" {
		return fmt.Sprintf("renewalinfo: HTTP %d: %s", e.StatusCode, e.Problem.Detail)
	}
	if e.Body != "" {
		return fmt.Sprintf("renewalinfo: HTTP %d: %s", e.StatusCode, strings.TrimSpace(e.Body))
	}
	return fmt.Sprintf("renewalinfo: HTTP %d", e.StatusCode)
}

func (e *HTTPError) Unwrap() error {
	if e != nil && e.StatusCode == http.StatusNotFound {
		return ErrNotFound
	}
	return nil
}

type directoryJSON struct {
	RenewalInfo string `json:"renewalInfo"`
}

type renewalInfoJSON struct {
	SuggestedWindow *struct {
		Start string `json:"start"`
		End   string `json:"end"`
	} `json:"suggestedWindow"`
	ExplanationURL string `json:"explanationURL"`
}

// DiscoverEndpoint reads the ACME directory and returns the renewalInfo URL.
// It returns ErrNotSupported if the directory does not advertise renewalInfo.
func (c *Client) DiscoverEndpoint(ctx context.Context, directoryURL string) (string, error) {
	body, _, err := c.getJSON(ctx, directoryURL)
	if err != nil {
		return "", err
	}
	var dir directoryJSON
	if err := json.Unmarshal(body, &dir); err != nil {
		return "", fmt.Errorf("renewalinfo: parse directory: %w", err)
	}
	if strings.TrimSpace(dir.RenewalInfo) == "" {
		return "", ErrNotSupported
	}
	return dir.RenewalInfo, nil
}

// Get fetches renewal information for cert from endpoint/{certID}.
// Retry-After is parsed as delta-seconds or an HTTP-date, then clamped to
// [MinRetryAfter, MaxRetryAfter]. A missing or invalid Retry-After becomes
// DefaultRetryAfter.
func (c *Client) Get(ctx context.Context, endpoint string, cert *x509.Certificate) (*Info, error) {
	id, err := CertID(cert)
	if err != nil {
		return nil, err
	}
	reqURL, err := joinURL(endpoint, id)
	if err != nil {
		return nil, err
	}
	body, hdr, err := c.getJSON(ctx, reqURL)
	if err != nil {
		return nil, err
	}

	var raw renewalInfoJSON
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("renewalinfo: parse renewalInfo: %w", err)
	}
	if raw.SuggestedWindow == nil {
		return nil, fmt.Errorf("renewalinfo: missing suggestedWindow")
	}
	start, err := time.Parse(time.RFC3339, raw.SuggestedWindow.Start)
	if err != nil {
		return nil, fmt.Errorf("renewalinfo: parse suggestedWindow.start: %w", err)
	}
	end, err := time.Parse(time.RFC3339, raw.SuggestedWindow.End)
	if err != nil {
		return nil, fmt.Errorf("renewalinfo: parse suggestedWindow.end: %w", err)
	}

	now := c.now()
	info := &Info{
		SuggestedWindow: Window{Start: start, End: end},
		ExplanationURL:  raw.ExplanationURL,
		RetryAfter:      retryAfter(hdr.Get("Retry-After"), now),
		FetchedAt:       now,
	}
	if err := info.Validate(); err != nil {
		return nil, err
	}
	return info, nil
}

func (c *Client) getJSON(ctx context.Context, rawURL string) ([]byte, http.Header, error) {
	if _, err := url.ParseRequestURI(rawURL); err != nil {
		return nil, nil, fmt.Errorf("renewalinfo: invalid URL %q: %w", rawURL, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent())

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return nil, nil, fmt.Errorf("renewalinfo: read response: %w", err)
	}
	if len(body) > maxBodyBytes {
		return nil, nil, fmt.Errorf("renewalinfo: response too large")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, nil, parseHTTPError(resp.StatusCode, resp.Header.Get("Content-Type"), body)
	}
	return body, resp.Header, nil
}

func parseHTTPError(status int, contentType string, body []byte) error {
	httpErr := &HTTPError{
		StatusCode: status,
		Body:       string(body),
	}
	if looksLikeProblem(contentType, body) {
		var p Problem
		if err := json.Unmarshal(body, &p); err == nil && (p.Detail != "" || p.Type != "") {
			httpErr.Problem = &p
		}
	}
	return httpErr
}

func looksLikeProblem(contentType string, body []byte) bool {
	ct := strings.ToLower(contentType)
	if strings.Contains(ct, "application/problem+json") || strings.Contains(ct, "application/json") {
		return true
	}
	trim := strings.TrimSpace(string(body))
	return strings.HasPrefix(trim, "{")
}

func retryAfter(header string, now time.Time) time.Duration {
	d, ok := parseRetryAfter(header, now)
	if !ok {
		return DefaultRetryAfter
	}
	return clampRetryAfter(d)
}

func parseRetryAfter(header string, now time.Time) (time.Duration, bool) {
	header = strings.TrimSpace(header)
	if header == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(header); err == nil {
		if secs < 0 {
			return 0, false
		}
		return time.Duration(secs) * time.Second, true
	}
	when, err := http.ParseTime(header)
	if err != nil {
		return 0, false
	}
	d := when.Sub(now)
	if d < 0 {
		d = 0
	}
	return d, true
}

func clampRetryAfter(d time.Duration) time.Duration {
	if d < MinRetryAfter {
		return MinRetryAfter
	}
	if d > MaxRetryAfter {
		return MaxRetryAfter
	}
	return d
}

func joinURL(endpoint, certID string) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return "", fmt.Errorf("renewalinfo: invalid endpoint %q: %w", endpoint, err)
	}
	if u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("renewalinfo: invalid endpoint %q", endpoint)
	}
	return u.JoinPath(certID).String(), nil
}

func (c *Client) httpClient() *http.Client {
	if c != nil && c.HTTPClient != nil {
		return c.HTTPClient
	}
	return defaultHTTPClient
}

func (c *Client) userAgent() string {
	if c != nil && c.UserAgent != "" {
		return c.UserAgent
	}
	return defaultUserAgent
}

func (c *Client) now() time.Time {
	if c != nil && c.Now != nil {
		return c.Now()
	}
	return time.Now()
}
