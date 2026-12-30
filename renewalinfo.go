// Package renewalinfo implements RFC 9773 ACME Renewal Information (ARI).
//
// ARI lets a certificate authority publish a suggested renewal window for an
// issued certificate. Clients compute a CertID from the certificate, fetch
// the CA's renewalInfo resource, and decide when to renew. This package is
// a small, dependency-free helper for monitors, custom ACME clients, and
// operators that need ARI without embedding a full ACME stack.
package renewalinfo

import (
	"errors"
	"time"
)

// Retry-After bounds applied to ACME renewalInfo responses.
// RFC 9773 §4.3.2 recommends treating values under one minute as one minute
// and values over one day as one day.
const (
	MinRetryAfter     = time.Minute
	MaxRetryAfter     = 24 * time.Hour
	DefaultRetryAfter = 6 * time.Hour
)

// Errors returned by this package.
var (
	ErrNilCertificate = errors.New("renewalinfo: certificate is nil")
	ErrMissingAKI     = errors.New("renewalinfo: certificate has no Authority Key Identifier")
	ErrInvalidCertID  = errors.New("renewalinfo: invalid CertID")
	ErrInvalidWindow  = errors.New("renewalinfo: invalid suggested window")
	ErrNotSupported   = errors.New("renewalinfo: ACME directory does not advertise renewalInfo")
	ErrNotFound       = errors.New("renewalinfo: renewal information not found")
)
