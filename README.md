**English** | [Türkçe](README.tr.md)

# renewalinfo

Zero-dependency Go library and CLI for [RFC 9773](https://www.rfc-editor.org/rfc/rfc9773.html) ACME Renewal Information (ARI).

## What ARI is and why it matters

ACME clients used to pick a renewal time from a local rule: a cron interval, a fixed number of days before expiry, or a percentage of the certificate lifetime. Those rules make it hard for a CA to shorten lifetimes, and they can pile renewals onto the same hour.

ARI lets the CA publish a `suggestedWindow` for each issued certificate. Clients fetch that window from an unauthenticated `renewalInfo` URL and renew inside it. The same mechanism lets a CA pull renewals forward before a mass-revocation or load spike.

This matters now because Let's Encrypt is moving to much shorter certificate lifetimes and uses ARI to trigger early renewal during revocation incidents. In Go, ARI support has lived inside full ACME clients. This package is a small reusable library for monitors, custom ACME clients, Kubernetes operators, and cron scripts, plus a CLI that can inspect a PEM file or a live TLS host.

## Features

- Compute the RFC 9773 CertID from an `x509.Certificate`
- Parse a CertID back into AKI and DER serial bytes
- Discover the `renewalInfo` URL from an ACME directory
- Fetch and validate a RenewalInfo object, including `Retry-After`
- Choose a uniform random renewal time inside the suggested window
- Decide whether to renew now, or fall back to a lifetime heuristic when the CA has no ARI
- Build the ACME newOrder `replaces` value
- CLI: `check` a PEM file or `host:port`, and `certid` for the identifier alone
- Standard library only; tests do not use the network

## Install

Library:

```bash
go get github.com/yilmazmurad/renewalinfo
```

CLI:

```bash
go install github.com/yilmazmurad/renewalinfo/cmd/renewalinfo@latest
```

Requires Go 1.24 or later.

## Library usage

```go
package main

import (
	"context"
	"crypto/x509"
	"fmt"
	"time"

	"github.com/yilmazmurad/renewalinfo"
)

func check(cert *x509.Certificate) error {
	id, err := renewalinfo.CertID(cert)
	if err != nil {
		return err
	}
	fmt.Println("CertID:", id)

	client := &renewalinfo.Client{}
	ctx := context.Background()
	endpoint, err := client.DiscoverEndpoint(ctx, "https://acme-v02.api.letsencrypt.org/directory")
	if err != nil {
		return err
	}
	info, err := client.Get(ctx, endpoint, cert)
	if err != nil {
		return err
	}

	decision := renewalinfo.Decide(info, cert, time.Now())
	if decision.RenewNow {
		fmt.Println("renew now:", decision.Reason)
		return nil
	}
	fmt.Println("next check:", decision.NextCheck)
	if info.ExplanationURL != "" {
		fmt.Println("explanation:", info.ExplanationURL)
	}
	return nil
}
```

The ACME newOrder `replaces` field is the same identifier:

```go
replaces, err := renewalinfo.ReplacesField(cert)
```

When the directory has no `renewalInfo` field, `DiscoverEndpoint` returns `ErrNotSupported`. Call `Fallback` in that case:

```go
decision := renewalinfo.Fallback(cert, time.Now())
```

## CLI usage

```bash
# Inspect a PEM file (leaf first; issuer optional)
renewalinfo check cert.pem

# Inspect a live TLS host
renewalinfo check example.com:443

# Use another ACME directory and print JSON
renewalinfo check --directory https://acme-staging-v02.api.letsencrypt.org/directory --json cert.pem

# Print only the CertID
renewalinfo certid cert.pem
```

Default directory: `https://acme-v02.api.letsencrypt.org/directory`.

`check` prints the CertID, suggested window in local time and UTC, explanation URL, and recommended action.

Exit codes:

| Code | Meaning |
| --- | --- |
| 0 | Renewal is not needed yet |
| 1 | Renew now |
| 2 | Error |

Live TLS checks read the presented leaf certificate. The CLI does not require a trusted chain, so it can still inspect an expired or mismatched host.

## Design notes

### CertID

RFC 9773 §4.1 defines:

```
base64url(AKI keyIdentifier) || "." || base64url(DER serial bytes)
```

Padding `=` is stripped. The serial is the DER INTEGER value, including a leading `0x00` when the high bit is set. The RFC example certificate yields:

```
aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE
```

`CertID` returns an error if the Authority Key Identifier is missing.

### Retry-After clamping

`Client.Get` accepts `Retry-After` as delta-seconds or an HTTP-date. Following RFC 9773 §4.3.2, values under one minute become one minute and values over one day become one day. A missing or invalid header becomes six hours, matching the RFC's long-term error default in §4.3.3.

### Renewal decision

`Decide` follows a cron-friendly reading of RFC 9773 §4.2:

- If the suggested window start has passed, or the window is entirely in the past, renew now.
- Otherwise select a uniform random time in the window and set the next check to the earlier of that time and `now + Retry-After`.

`Window.RenewalTime` is deterministic when given a seeded `*rand.Rand`.

### Fallback heuristic

When the CA does not advertise ARI:

- Lifetime longer than 10 days: renew at two-thirds of validity
- Lifetime of 10 days or less: renew at half of validity

Expired certificates renew immediately.

## Testing

```bash
gofmt -l .
go vet ./...
go test -race -coverprofile=coverage.out ./...
go tool cover -func=coverage.out
```

Tests generate certificates with `crypto/x509` and use `httptest` fake CAs. They cover the RFC CertID vector, high-bit serials, missing AKI, `Retry-After` variants, 404 problem documents, and malformed JSON.

## License

MIT. See [LICENSE](LICENSE).
