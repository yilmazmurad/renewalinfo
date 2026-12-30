package renewalinfo

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"strings"
)

// CertID returns the RFC 9773 §4.1 certificate identifier:
// base64url(AKI keyIdentifier) + "." + base64url(DER serial bytes),
// with padding stripped from both parts.
//
// The serial encoding is the DER INTEGER value, including a leading 0x00
// when the high bit of the first serial byte is set. CertID returns
// ErrMissingAKI if the certificate has no Authority Key Identifier.
func CertID(cert *x509.Certificate) (string, error) {
	if cert == nil {
		return "", ErrNilCertificate
	}
	if len(cert.AuthorityKeyId) == 0 {
		return "", ErrMissingAKI
	}
	serial, err := derSerialBytes(cert)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(cert.AuthorityKeyId) + "." +
		base64.RawURLEncoding.EncodeToString(serial), nil
}

// ParseCertID splits an RFC 9773 CertID into the AKI keyIdentifier bytes
// and the DER-encoded serial number bytes.
func ParseCertID(s string) (aki, serial []byte, err error) {
	akiPart, serialPart, ok := strings.Cut(s, ".")
	if !ok || akiPart == "" || serialPart == "" || strings.Contains(serialPart, ".") {
		return nil, nil, fmt.Errorf("%w: %q", ErrInvalidCertID, s)
	}
	aki, err = base64.RawURLEncoding.DecodeString(akiPart)
	if err != nil || len(aki) == 0 {
		return nil, nil, fmt.Errorf("%w: AKI: %q", ErrInvalidCertID, s)
	}
	serial, err = base64.RawURLEncoding.DecodeString(serialPart)
	if err != nil || len(serial) == 0 {
		return nil, nil, fmt.Errorf("%w: serial: %q", ErrInvalidCertID, s)
	}
	return aki, serial, nil
}

// ReplacesField returns the CertID string used in the ACME newOrder
// "replaces" field (RFC 9773 §5).
func ReplacesField(cert *x509.Certificate) (string, error) {
	return CertID(cert)
}

func derSerialBytes(cert *x509.Certificate) ([]byte, error) {
	if cert.SerialNumber == nil {
		return nil, fmt.Errorf("renewalinfo: certificate serial number is nil")
	}
	der, err := asn1.Marshal(cert.SerialNumber)
	if err != nil {
		return nil, fmt.Errorf("renewalinfo: marshal serial: %w", err)
	}
	var raw asn1.RawValue
	if _, err := asn1.Unmarshal(der, &raw); err != nil {
		return nil, fmt.Errorf("renewalinfo: unmarshal serial: %w", err)
	}
	if len(raw.Bytes) == 0 {
		return nil, fmt.Errorf("renewalinfo: empty DER serial")
	}
	return raw.Bytes, nil
}
