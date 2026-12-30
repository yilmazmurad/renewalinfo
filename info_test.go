package renewalinfo

import (
	"errors"
	"math/rand"
	"testing"
	"time"
)

func TestWindowValidate(t *testing.T) {
	start := time.Date(2026, 1, 2, 4, 0, 0, 0, time.UTC)
	end := start.Add(24 * time.Hour)

	tests := []struct {
		name    string
		window  Window
		wantErr bool
	}{
		{name: "valid", window: Window{Start: start, End: end}},
		{name: "end equals start", window: Window{Start: start, End: start}, wantErr: true},
		{name: "end before start", window: Window{Start: end, End: start}, wantErr: true},
		{name: "zero times", window: Window{}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.window.Validate()
			if tt.wantErr {
				if !errors.Is(err, ErrInvalidWindow) {
					t.Fatalf("Validate error = %v, want %v", err, ErrInvalidWindow)
				}
				return
			}
			if err != nil {
				t.Fatalf("Validate: %v", err)
			}
		})
	}
}

func TestWindowRenewalTime(t *testing.T) {
	start := time.Date(2026, 1, 2, 4, 0, 0, 0, time.UTC)
	end := start.Add(24 * time.Hour)
	w := Window{Start: start, End: end}

	rnd := rand.New(rand.NewSource(1))
	first := w.RenewalTime(rnd)
	if first.Before(start) || !first.Before(end) {
		t.Fatalf("RenewalTime %s outside [%s, %s)", first, start, end)
	}

	rnd2 := rand.New(rand.NewSource(1))
	second := w.RenewalTime(rnd2)
	if !first.Equal(second) {
		t.Fatalf("seeded RenewalTime not deterministic: %s vs %s", first, second)
	}

	rnd3 := rand.New(rand.NewSource(2))
	third := w.RenewalTime(rnd3)
	if first.Equal(third) {
		t.Fatalf("different seeds produced the same RenewalTime %s", first)
	}

	invalid := Window{Start: end, End: start}
	if got := invalid.RenewalTime(rand.New(rand.NewSource(1))); !got.Equal(end) {
		t.Fatalf("invalid window RenewalTime = %s, want start %s", got, end)
	}

	if got := w.RenewalTime(nil); got.Before(start) || !got.Before(end) {
		t.Fatalf("nil rand RenewalTime %s outside window", got)
	}
}

func TestInfoValidate(t *testing.T) {
	start := time.Date(2026, 1, 2, 4, 0, 0, 0, time.UTC)
	valid := Info{
		SuggestedWindow: Window{Start: start, End: start.Add(time.Hour)},
		ExplanationURL:  "https://acme.example.com/docs/ari",
		RetryAfter:      time.Hour,
		FetchedAt:       start,
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}

	invalid := valid
	invalid.SuggestedWindow.End = start
	if err := invalid.Validate(); !errors.Is(err, ErrInvalidWindow) {
		t.Fatalf("Validate error = %v, want %v", err, ErrInvalidWindow)
	}

	var nilInfo *Info
	if err := nilInfo.Validate(); err == nil {
		t.Fatal("nil Info Validate succeeded")
	}
}
