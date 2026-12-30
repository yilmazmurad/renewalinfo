package renewalinfo

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"testing"
)

func TestCertIDRFC9773Vector(t *testing.T) {
	pemBytes, err := os.ReadFile("testdata/rfc9773-example.pem")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		t.Fatal("failed to decode RFC example PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse RFC example certificate: %v", err)
	}

	got, err := CertID(cert)
	if err != nil {
		t.Fatalf("CertID: %v", err)
	}
	const want = "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"
	if got != want {
		t.Fatalf("CertID = %q, want %q", got, want)
	}
}

func TestCertID(t *testing.T) {
	aki := mustAKI()

	tests := []struct {
		name    string
		cert    *x509.Certificate
		want    string
		wantErr error
	}{
		{
			name: "high-bit serial includes DER leading zero",
			cert: mustCert(t, certOpts{
				serial: big.NewInt(0x87654321),
				aki:    aki,
			}),
			want: "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE",
		},
		{
			name: "low-bit serial has no extra leading zero",
			cert: mustCert(t, certOpts{
				serial: big.NewInt(0x1234),
				aki:    aki,
			}),
			want: "aYhba4dGQEHhs3uEe6CuLN4ByNQ.EjQ",
		},
		{
			name:    "nil certificate",
			cert:    nil,
			wantErr: ErrNilCertificate,
		},
		{
			name: "missing AKI",
			cert: mustCert(t, certOpts{
				serial: big.NewInt(1),
			}),
			wantErr: ErrMissingAKI,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := CertID(tt.cert)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("CertID error = %v, want %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("CertID: %v", err)
			}
			if got != tt.want {
				t.Fatalf("CertID = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestReplacesField(t *testing.T) {
	cert := mustCert(t, certOpts{serial: big.NewInt(0x87654321), aki: mustAKI()})
	got, err := ReplacesField(cert)
	if err != nil {
		t.Fatalf("ReplacesField: %v", err)
	}
	id, err := CertID(cert)
	if err != nil {
		t.Fatalf("CertID: %v", err)
	}
	if got != id {
		t.Fatalf("ReplacesField = %q, CertID = %q", got, id)
	}
}

func TestParseCertID(t *testing.T) {
	aki := mustAKI()
	serial := []byte{0x00, 0x87, 0x65, 0x43, 0x21}

	gotAKI, gotSerial, err := ParseCertID("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE")
	if err != nil {
		t.Fatalf("ParseCertID: %v", err)
	}
	if !bytes.Equal(gotAKI, aki) {
		t.Fatalf("AKI = %x, want %x", gotAKI, aki)
	}
	if !bytes.Equal(gotSerial, serial) {
		t.Fatalf("serial = %x, want %x", gotSerial, serial)
	}

	roundTrip, err := CertID(mustCert(t, certOpts{serial: big.NewInt(0x87654321), aki: aki}))
	if err != nil {
		t.Fatalf("CertID: %v", err)
	}
	gotAKI, gotSerial, err = ParseCertID(roundTrip)
	if err != nil {
		t.Fatalf("ParseCertID round trip: %v", err)
	}
	if !bytes.Equal(gotAKI, aki) || !bytes.Equal(gotSerial, serial) {
		t.Fatalf("round trip mismatch aki=%x serial=%x", gotAKI, gotSerial)
	}

	invalid := []string{
		"",
		"nodot",
		".abc",
		"abc.",
		"abc.def.ghi",
		"@@@.AIdlQyE",
		"aYhba4dGQEHhs3uEe6CuLN4ByNQ.@@@",
		"aYhba4dGQEHhs3uEe6CuLN4ByNQ.=",
	}
	for _, s := range invalid {
		if _, _, err := ParseCertID(s); !errors.Is(err, ErrInvalidCertID) {
			t.Errorf("ParseCertID(%q) error = %v, want %v", s, err, ErrInvalidCertID)
		}
	}
}

func TestCertIDNilSerial(t *testing.T) {
	cert := &x509.Certificate{AuthorityKeyId: mustAKI()}
	if _, err := CertID(cert); err == nil {
		t.Fatal("CertID succeeded with nil serial")
	}
}
