package renewalinfo

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

func mustKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return key
}

type certOpts struct {
	serial    *big.Int
	aki       []byte
	notBefore time.Time
	notAfter  time.Time
	cn        string
}

func mustCert(t *testing.T, opts certOpts) *x509.Certificate {
	t.Helper()
	if opts.serial == nil {
		opts.serial = big.NewInt(1)
	}
	if opts.notBefore.IsZero() {
		opts.notBefore = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	if opts.notAfter.IsZero() {
		opts.notAfter = opts.notBefore.Add(90 * 24 * time.Hour)
	}
	if opts.cn == "" {
		opts.cn = "example.com"
	}
	key := mustKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:   opts.serial,
		Subject:        pkix.Name{CommonName: opts.cn},
		NotBefore:      opts.notBefore,
		NotAfter:       opts.notAfter,
		AuthorityKeyId: opts.aki,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return cert
}

func mustAKI() []byte {
	return []byte{
		0x69, 0x88, 0x5B, 0x6B, 0x87, 0x46, 0x40, 0x41, 0xE1, 0xB3,
		0x7B, 0x84, 0x7B, 0xA0, 0xAE, 0x2C, 0xDE, 0x01, 0xC8, 0xD4,
	}
}
