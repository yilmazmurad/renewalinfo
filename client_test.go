package renewalinfo

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDiscoverEndpoint(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/directory", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") != "application/json" {
			t.Errorf("Accept = %q", r.Header.Get("Accept"))
		}
		if ua := r.Header.Get("User-Agent"); ua != "test-agent" {
			t.Errorf("User-Agent = %q", ua)
		}
		io.WriteString(w, `{"newNonce":"https://acme.example/nonce","renewalInfo":"https://acme.example/renewal-info"}`)
	})
	mux.HandleFunc("/no-ari", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"newNonce":"https://acme.example/nonce"}`)
	})
	mux.HandleFunc("/empty-ari", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"renewalInfo":""}`)
	})
	mux.HandleFunc("/bad-json", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{`)
	})
	mux.HandleFunc("/error", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusInternalServerError)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	client := &Client{HTTPClient: srv.Client(), UserAgent: "test-agent"}
	ctx := context.Background()

	got, err := client.DiscoverEndpoint(ctx, srv.URL+"/directory")
	if err != nil {
		t.Fatalf("DiscoverEndpoint: %v", err)
	}
	if got != "https://acme.example/renewal-info" {
		t.Fatalf("endpoint = %q", got)
	}

	if _, err := client.DiscoverEndpoint(ctx, srv.URL+"/no-ari"); !errors.Is(err, ErrNotSupported) {
		t.Fatalf("missing renewalInfo error = %v, want %v", err, ErrNotSupported)
	}
	if _, err := client.DiscoverEndpoint(ctx, srv.URL+"/empty-ari"); !errors.Is(err, ErrNotSupported) {
		t.Fatalf("empty renewalInfo error = %v, want %v", err, ErrNotSupported)
	}
	if _, err := client.DiscoverEndpoint(ctx, srv.URL+"/bad-json"); err == nil {
		t.Fatal("malformed directory JSON succeeded")
	}
	if _, err := client.DiscoverEndpoint(ctx, srv.URL+"/error"); err == nil {
		t.Fatal("directory HTTP error succeeded")
	}
	if _, err := client.DiscoverEndpoint(ctx, "://bad"); err == nil {
		t.Fatal("invalid directory URL succeeded")
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := client.DiscoverEndpoint(canceled, srv.URL+"/directory"); err == nil {
		t.Fatal("canceled context succeeded")
	}
}

func TestGet(t *testing.T) {
	cert := mustCert(t, certOpts{serial: big.NewInt(0x87654321), aki: mustAKI()})
	certID, err := CertID(cert)
	if err != nil {
		t.Fatalf("CertID: %v", err)
	}

	fixedNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	windowJSON := `{
		"suggestedWindow": {
			"start": "2026-06-10T04:00:00Z",
			"end": "2026-06-11T04:00:00Z"
		},
		"explanationURL": "https://acme.example.com/docs/ari"
	}`

	mux := http.NewServeMux()
	mux.HandleFunc("/renewal-info/"+certID, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("method = %s", r.Method)
		}
		if r.Header.Get("Accept") != "application/json" {
			t.Errorf("Accept = %q", r.Header.Get("Accept"))
		}
		w.Header().Set("Retry-After", "21600")
		io.WriteString(w, windowJSON)
	})
	mux.HandleFunc("/retry-date/"+certID, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", fixedNow.Add(2*time.Hour).Format(http.TimeFormat))
		io.WriteString(w, windowJSON)
	})
	mux.HandleFunc("/retry-short/"+certID, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "5")
		io.WriteString(w, windowJSON)
	})
	mux.HandleFunc("/retry-long/"+certID, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "172800")
		io.WriteString(w, windowJSON)
	})
	mux.HandleFunc("/retry-missing/"+certID, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, windowJSON)
	})
	mux.HandleFunc("/retry-invalid/"+certID, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "soon")
		io.WriteString(w, windowJSON)
	})
	mux.HandleFunc("/retry-past/"+certID, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", fixedNow.Add(-time.Hour).Format(http.TimeFormat))
		io.WriteString(w, windowJSON)
	})
	mux.HandleFunc("/not-found/"+certID, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, `{"type":"urn:ietf:params:acme:error:malformed","detail":"unknown certificate","status":404}`)
	})
	mux.HandleFunc("/server-error/"+certID, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		io.WriteString(w, "upstream failed")
	})
	mux.HandleFunc("/problem/"+certID, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `{"type":"urn:ietf:params:acme:error:unauthorized","detail":"denied","status":403}`)
	})
	mux.HandleFunc("/bad-json/"+certID, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{`)
	})
	mux.HandleFunc("/bad-window/"+certID, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"suggestedWindow":{"start":"2026-06-11T04:00:00Z","end":"2026-06-10T04:00:00Z"}}`)
	})
	mux.HandleFunc("/bad-time/"+certID, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"suggestedWindow":{"start":"tomorrow","end":"2026-06-11T04:00:00Z"}}`)
	})
	mux.HandleFunc("/missing-window/"+certID, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"explanationURL":"https://example.com"}`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	client := &Client{
		HTTPClient: srv.Client(),
		UserAgent:  "renewalinfo-test",
		Now:        func() time.Time { return fixedNow },
	}
	ctx := context.Background()

	info, err := client.Get(ctx, srv.URL+"/renewal-info", cert)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !info.SuggestedWindow.Start.Equal(time.Date(2026, 6, 10, 4, 0, 0, 0, time.UTC)) {
		t.Fatalf("start = %s", info.SuggestedWindow.Start)
	}
	if !info.SuggestedWindow.End.Equal(time.Date(2026, 6, 11, 4, 0, 0, 0, time.UTC)) {
		t.Fatalf("end = %s", info.SuggestedWindow.End)
	}
	if info.ExplanationURL != "https://acme.example.com/docs/ari" {
		t.Fatalf("explanationURL = %q", info.ExplanationURL)
	}
	if info.RetryAfter != 6*time.Hour {
		t.Fatalf("RetryAfter = %s, want 6h", info.RetryAfter)
	}
	if !info.FetchedAt.Equal(fixedNow) {
		t.Fatalf("FetchedAt = %s, want %s", info.FetchedAt, fixedNow)
	}

	info, err = client.Get(ctx, srv.URL+"/retry-date/", cert)
	if err != nil {
		t.Fatalf("Get HTTP-date Retry-After: %v", err)
	}
	if info.RetryAfter != 2*time.Hour {
		t.Fatalf("HTTP-date RetryAfter = %s, want 2h", info.RetryAfter)
	}

	info, err = client.Get(ctx, srv.URL+"/retry-short", cert)
	if err != nil {
		t.Fatalf("Get short Retry-After: %v", err)
	}
	if info.RetryAfter != MinRetryAfter {
		t.Fatalf("short RetryAfter = %s, want %s", info.RetryAfter, MinRetryAfter)
	}

	info, err = client.Get(ctx, srv.URL+"/retry-long", cert)
	if err != nil {
		t.Fatalf("Get long Retry-After: %v", err)
	}
	if info.RetryAfter != MaxRetryAfter {
		t.Fatalf("long RetryAfter = %s, want %s", info.RetryAfter, MaxRetryAfter)
	}

	info, err = client.Get(ctx, srv.URL+"/retry-missing", cert)
	if err != nil {
		t.Fatalf("Get missing Retry-After: %v", err)
	}
	if info.RetryAfter != DefaultRetryAfter {
		t.Fatalf("missing RetryAfter = %s, want %s", info.RetryAfter, DefaultRetryAfter)
	}

	info, err = client.Get(ctx, srv.URL+"/retry-invalid", cert)
	if err != nil {
		t.Fatalf("Get invalid Retry-After: %v", err)
	}
	if info.RetryAfter != DefaultRetryAfter {
		t.Fatalf("invalid RetryAfter = %s, want %s", info.RetryAfter, DefaultRetryAfter)
	}

	info, err = client.Get(ctx, srv.URL+"/retry-past", cert)
	if err != nil {
		t.Fatalf("Get past Retry-After: %v", err)
	}
	if info.RetryAfter != MinRetryAfter {
		t.Fatalf("past RetryAfter = %s, want %s", info.RetryAfter, MinRetryAfter)
	}

	_, err = client.Get(ctx, srv.URL+"/not-found", cert)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("404 error = %v, want %v", err, ErrNotFound)
	}
	var httpErr *HTTPError
	if !errors.As(err, &httpErr) {
		t.Fatalf("404 error type = %T", err)
	}
	if httpErr.StatusCode != http.StatusNotFound {
		t.Fatalf("404 status = %d", httpErr.StatusCode)
	}
	if httpErr.Problem == nil || httpErr.Problem.Detail != "unknown certificate" {
		t.Fatalf("404 problem = %+v", httpErr.Problem)
	}
	if !strings.Contains(err.Error(), "unknown certificate") {
		t.Fatalf("404 error string = %q", err.Error())
	}

	_, err = client.Get(ctx, srv.URL+"/server-error", cert)
	if !errors.As(err, &httpErr) || httpErr.StatusCode != http.StatusBadGateway {
		t.Fatalf("502 error = %v", err)
	}

	_, err = client.Get(ctx, srv.URL+"/problem", cert)
	if !errors.As(err, &httpErr) || httpErr.Problem == nil || httpErr.Problem.Detail != "denied" {
		t.Fatalf("problem error = %v", err)
	}

	if _, err := client.Get(ctx, srv.URL+"/bad-json", cert); err == nil {
		t.Fatal("malformed renewalInfo JSON succeeded")
	}
	if _, err := client.Get(ctx, srv.URL+"/bad-window", cert); !errors.Is(err, ErrInvalidWindow) {
		t.Fatalf("invalid window error = %v", err)
	}
	if _, err := client.Get(ctx, srv.URL+"/bad-time", cert); err == nil {
		t.Fatal("invalid timestamp succeeded")
	}
	if _, err := client.Get(ctx, srv.URL+"/missing-window", cert); err == nil {
		t.Fatal("missing suggestedWindow succeeded")
	}
	if _, err := client.Get(ctx, srv.URL+"/renewal-info", nil); !errors.Is(err, ErrNilCertificate) {
		t.Fatalf("nil cert error = %v", err)
	}
	noAKI := mustCert(t, certOpts{serial: big.NewInt(2)})
	if _, err := client.Get(ctx, srv.URL+"/renewal-info", noAKI); !errors.Is(err, ErrMissingAKI) {
		t.Fatalf("missing AKI error = %v", err)
	}
	if _, err := client.Get(ctx, "://bad", cert); err == nil {
		t.Fatal("invalid endpoint succeeded")
	}
	if _, err := client.Get(ctx, "/relative", cert); err == nil {
		t.Fatal("relative endpoint succeeded")
	}
}

func TestGetBadEndTimestampAndOversize(t *testing.T) {
	cert := mustCert(t, certOpts{serial: big.NewInt(4), aki: mustAKI()})
	certID, err := CertID(cert)
	if err != nil {
		t.Fatalf("CertID: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/bad-end/"+certID, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"suggestedWindow":{"start":"2026-06-10T04:00:00Z","end":"later"}}`)
	})
	mux.HandleFunc("/huge/"+certID, func(w http.ResponseWriter, r *http.Request) {
		w.Write(bytesRepeat('a', maxBodyBytes+2))
	})
	mux.HandleFunc("/plain-404/"+certID, func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	client := &Client{HTTPClient: srv.Client()}
	if _, err := client.Get(context.Background(), srv.URL+"/bad-end", cert); err == nil {
		t.Fatal("invalid end timestamp succeeded")
	}
	if _, err := client.Get(context.Background(), srv.URL+"/huge", cert); err == nil {
		t.Fatal("oversized body succeeded")
	}
	_, err = client.Get(context.Background(), srv.URL+"/plain-404", cert)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("plain 404 error = %v", err)
	}
}

func bytesRepeat(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

func TestGetDefaultClientAndNow(t *testing.T) {
	cert := mustCert(t, certOpts{serial: big.NewInt(3), aki: mustAKI()})
	certID, err := CertID(cert)
	if err != nil {
		t.Fatalf("CertID: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/"+certID) {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Retry-After", "3600")
		json.NewEncoder(w).Encode(map[string]any{
			"suggestedWindow": map[string]string{
				"start": "2026-07-01T00:00:00Z",
				"end":   "2026-07-02T00:00:00Z",
			},
		})
	}))
	t.Cleanup(srv.Close)

	var client Client
	info, err := client.Get(context.Background(), srv.URL, cert)
	if err != nil {
		t.Fatalf("Get with zero Client: %v", err)
	}
	if info.RetryAfter != time.Hour {
		t.Fatalf("RetryAfter = %s", info.RetryAfter)
	}
	if info.FetchedAt.IsZero() {
		t.Fatal("FetchedAt was not set")
	}
}

func TestHTTPErrorError(t *testing.T) {
	err := &HTTPError{StatusCode: 500, Body: "boom"}
	if !strings.Contains(err.Error(), "500") {
		t.Fatalf("Error() = %q", err.Error())
	}
	err.Problem = &Problem{Detail: "detailed"}
	if !strings.Contains(err.Error(), "detailed") {
		t.Fatalf("Error() with problem = %q", err.Error())
	}

	empty := &HTTPError{StatusCode: 503}
	if empty.Error() != "renewalinfo: HTTP 503" {
		t.Fatalf("empty Error() = %q", empty.Error())
	}
	var nilErr *HTTPError
	if nilErr.Error() == "" {
		t.Fatal("nil HTTPError Error() was empty")
	}
	if nilErr.Unwrap() != nil {
		t.Fatal("nil HTTPError Unwrap was not nil")
	}
	if (&HTTPError{StatusCode: 500}).Unwrap() != nil {
		t.Fatal("non-404 Unwrap should be nil")
	}
}

func TestParseRetryAfterNegative(t *testing.T) {
	if _, ok := parseRetryAfter("-1", time.Now()); ok {
		t.Fatal("negative Retry-After parsed as valid")
	}
}
