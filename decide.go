package renewalinfo

import (
	"crypto/x509"
	"math/rand"
	"time"
)

const shortLifetime = 10 * 24 * time.Hour

// Decision is the outcome of Decide or Fallback.
type Decision struct {
	RenewNow     bool
	RenewalTime  time.Time
	NextCheck    time.Time
	Reason       string
	UsedFallback bool
}

// Decide reports whether cert should be renewed now according to ARI.
// If info is nil, Decide uses Fallback. Renewal is recommended immediately
// when the suggested window start has passed (including a window entirely
// in the past). Otherwise NextCheck is the earlier of a uniformly selected
// renewal time and now+RetryAfter.
func Decide(info *Info, cert *x509.Certificate, now time.Time) Decision {
	if info == nil {
		return Fallback(cert, now)
	}
	if cert != nil && !now.Before(cert.NotAfter) {
		return Decision{
			RenewNow:    true,
			RenewalTime: now,
			NextCheck:   now,
			Reason:      "certificate has expired",
		}
	}
	if err := info.Validate(); err != nil {
		return Fallback(cert, now)
	}

	window := info.SuggestedWindow
	if !now.Before(window.Start) {
		return Decision{
			RenewNow:    true,
			RenewalTime: now,
			NextCheck:   now,
			Reason:      "suggested renewal window has started",
		}
	}

	selected := window.RenewalTime(rand.New(rand.NewSource(now.UnixNano())))
	retry := info.RetryAfter
	if retry <= 0 {
		retry = DefaultRetryAfter
	}
	next := selected
	checkAt := now.Add(retry)
	if checkAt.Before(next) {
		next = checkAt
	}
	return Decision{
		RenewNow:    false,
		RenewalTime: selected,
		NextCheck:   next,
		Reason:      "waiting for suggested renewal window",
	}
}

// Fallback chooses a renewal time when the CA does not provide ARI.
// Certificates with a lifetime of 10 days or less renew at half of their
// validity; longer-lived certificates renew at two-thirds of validity.
func Fallback(cert *x509.Certificate, now time.Time) Decision {
	if cert == nil {
		return Decision{
			Reason:       "certificate is nil",
			UsedFallback: true,
		}
	}
	if !now.Before(cert.NotAfter) {
		return Decision{
			RenewNow:     true,
			RenewalTime:  now,
			NextCheck:    now,
			Reason:       "certificate has expired",
			UsedFallback: true,
		}
	}

	lifetime := cert.NotAfter.Sub(cert.NotBefore)
	var renewAt time.Time
	var reason string
	if lifetime <= shortLifetime {
		renewAt = cert.NotBefore.Add(lifetime / 2)
		reason = "fallback: renew at 1/2 of certificate lifetime"
	} else {
		renewAt = cert.NotBefore.Add(lifetime * 2 / 3)
		reason = "fallback: renew at 2/3 of certificate lifetime"
	}
	if !now.Before(renewAt) {
		return Decision{
			RenewNow:     true,
			RenewalTime:  renewAt,
			NextCheck:    now,
			Reason:       reason,
			UsedFallback: true,
		}
	}
	return Decision{
		RenewNow:     false,
		RenewalTime:  renewAt,
		NextCheck:    renewAt,
		Reason:       reason,
		UsedFallback: true,
	}
}
