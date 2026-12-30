package renewalinfo

import (
	"fmt"
	"math/rand"
	"time"
)

// Window is the suggested renewal interval from an ACME RenewalInfo object.
type Window struct {
	Start time.Time
	End   time.Time
}

// Validate reports whether the window is usable. RFC 9773 §4.2 requires
// End to be strictly after Start.
func (w Window) Validate() error {
	if w.Start.IsZero() || w.End.IsZero() || !w.End.After(w.Start) {
		return fmt.Errorf("%w: start=%s end=%s", ErrInvalidWindow, w.Start.UTC().Format(time.RFC3339), w.End.UTC().Format(time.RFC3339))
	}
	return nil
}

// RenewalTime returns a uniformly random instant in [Start, End).
// A nil rnd uses a time-seeded source. The same seed yields the same result.
// If the window is invalid, RenewalTime returns Start.
func (w Window) RenewalTime(rnd *rand.Rand) time.Time {
	d := w.End.Sub(w.Start)
	if d <= 0 {
		return w.Start
	}
	if rnd == nil {
		rnd = rand.New(rand.NewSource(time.Now().UnixNano()))
	}
	n := int64(d)
	if n <= 0 {
		return w.Start
	}
	return w.Start.Add(time.Duration(rnd.Int63n(n)))
}

// Info is a parsed ACME RenewalInfo response plus client metadata.
type Info struct {
	SuggestedWindow Window
	ExplanationURL  string
	RetryAfter      time.Duration
	FetchedAt       time.Time
}

// Validate checks that the RenewalInfo object has a usable suggested window.
func (i *Info) Validate() error {
	if i == nil {
		return fmt.Errorf("renewalinfo: info is nil")
	}
	return i.SuggestedWindow.Validate()
}
