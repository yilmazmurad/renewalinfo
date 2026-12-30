package renewalinfo

import (
	"math/big"
	"testing"
	"time"
)

func TestDecide(t *testing.T) {
	cert := mustCert(t, certOpts{
		serial:    big.NewInt(10),
		aki:       mustAKI(),
		notBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		notAfter:  time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC),
	})
	window := Window{
		Start: time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC),
		End:   time.Date(2026, 3, 2, 0, 0, 0, 0, time.UTC),
	}
	info := &Info{
		SuggestedWindow: window,
		RetryAfter:      6 * time.Hour,
	}

	t.Run("before window", func(t *testing.T) {
		now := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
		d := Decide(info, cert, now)
		if d.RenewNow {
			t.Fatal("expected wait before window start")
		}
		if d.UsedFallback {
			t.Fatal("did not expect fallback")
		}
		if d.RenewalTime.Before(window.Start) || !d.RenewalTime.Before(window.End) {
			t.Fatalf("RenewalTime %s outside window", d.RenewalTime)
		}
		wantMax := now.Add(info.RetryAfter)
		if d.NextCheck.After(d.RenewalTime) && d.NextCheck.After(wantMax) {
			t.Fatalf("NextCheck %s after both selected time and now+RetryAfter", d.NextCheck)
		}
		if !d.NextCheck.Equal(d.RenewalTime) && !d.NextCheck.Equal(wantMax) {
			if d.RenewalTime.Before(wantMax) {
				if !d.NextCheck.Equal(d.RenewalTime) {
					t.Fatalf("NextCheck = %s, want selected %s", d.NextCheck, d.RenewalTime)
				}
			} else if !d.NextCheck.Equal(wantMax) {
				t.Fatalf("NextCheck = %s, want now+RetryAfter %s", d.NextCheck, wantMax)
			}
		}
		if d.NextCheck.Before(now) {
			t.Fatalf("NextCheck %s before now", d.NextCheck)
		}
	})

	t.Run("window start passed", func(t *testing.T) {
		now := window.Start
		d := Decide(info, cert, now)
		if !d.RenewNow {
			t.Fatal("expected renew now when window start has passed")
		}
	})

	t.Run("window entirely in the past", func(t *testing.T) {
		now := window.End.Add(time.Hour)
		d := Decide(info, cert, now)
		if !d.RenewNow {
			t.Fatal("expected renew now when window is in the past")
		}
	})

	t.Run("nil info uses fallback", func(t *testing.T) {
		now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
		d := Decide(nil, cert, now)
		if !d.UsedFallback {
			t.Fatal("expected fallback when info is nil")
		}
	})

	t.Run("expired certificate", func(t *testing.T) {
		now := cert.NotAfter
		d := Decide(info, cert, now)
		if !d.RenewNow {
			t.Fatal("expected renew now for expired certificate")
		}
	})

	t.Run("invalid info uses fallback", func(t *testing.T) {
		now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
		bad := &Info{SuggestedWindow: Window{Start: window.End, End: window.Start}}
		d := Decide(bad, cert, now)
		if !d.UsedFallback {
			t.Fatal("expected fallback for invalid ARI window")
		}
	})

	t.Run("zero retry after uses default", func(t *testing.T) {
		now := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
		zero := *info
		zero.RetryAfter = 0
		d := Decide(&zero, cert, now)
		if d.RenewNow {
			t.Fatal("expected wait")
		}
		if d.NextCheck.After(now.Add(DefaultRetryAfter)) && d.NextCheck.After(d.RenewalTime) {
			t.Fatalf("NextCheck %s ignored default Retry-After", d.NextCheck)
		}
	})
}

func TestFallback(t *testing.T) {
	longLived := mustCert(t, certOpts{
		serial:    big.NewInt(11),
		aki:       mustAKI(),
		notBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		notAfter:  time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC), // 90 days
	})
	lifetime := longLived.NotAfter.Sub(longLived.NotBefore)
	renewAt := longLived.NotBefore.Add(lifetime * 2 / 3)

	d := Fallback(longLived, longLived.NotBefore.Add(24*time.Hour))
	if d.RenewNow {
		t.Fatal("90-day cert should not renew on day 1")
	}
	if !d.UsedFallback {
		t.Fatal("expected fallback")
	}
	if !d.RenewalTime.Equal(renewAt) {
		t.Fatalf("RenewalTime = %s, want %s", d.RenewalTime, renewAt)
	}
	if !d.NextCheck.Equal(renewAt) {
		t.Fatalf("NextCheck = %s, want %s", d.NextCheck, renewAt)
	}

	d = Fallback(longLived, renewAt)
	if !d.RenewNow {
		t.Fatal("expected renew at 2/3 of 90-day lifetime")
	}

	shortLived := mustCert(t, certOpts{
		serial:    big.NewInt(12),
		aki:       mustAKI(),
		notBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		notAfter:  time.Date(2026, 1, 8, 0, 0, 0, 0, time.UTC), // 7 days
	})
	half := shortLived.NotBefore.Add(shortLived.NotAfter.Sub(shortLived.NotBefore) / 2)
	d = Fallback(shortLived, shortLived.NotBefore.Add(time.Hour))
	if d.RenewNow {
		t.Fatal("7-day cert should not renew after one hour")
	}
	if !d.RenewalTime.Equal(half) {
		t.Fatalf("short-lived RenewalTime = %s, want %s", d.RenewalTime, half)
	}
	d = Fallback(shortLived, half)
	if !d.RenewNow {
		t.Fatal("expected renew at 1/2 of short lifetime")
	}

	tenDay := mustCert(t, certOpts{
		serial:    big.NewInt(13),
		aki:       mustAKI(),
		notBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		notAfter:  time.Date(2026, 1, 11, 0, 0, 0, 0, time.UTC),
	})
	tenHalf := tenDay.NotBefore.Add(10 * 24 * time.Hour / 2)
	d = Fallback(tenDay, tenDay.NotBefore)
	if !d.RenewalTime.Equal(tenHalf) {
		t.Fatalf("10-day RenewalTime = %s, want %s", d.RenewalTime, tenHalf)
	}

	d = Fallback(nil, time.Now())
	if d.RenewNow {
		t.Fatal("nil cert should not request renewal")
	}

	expired := mustCert(t, certOpts{
		serial:    big.NewInt(14),
		aki:       mustAKI(),
		notBefore: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		notAfter:  time.Date(2025, 2, 1, 0, 0, 0, 0, time.UTC),
	})
	d = Fallback(expired, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if !d.RenewNow {
		t.Fatal("expired cert should renew now")
	}
}
