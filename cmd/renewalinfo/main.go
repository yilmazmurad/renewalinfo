// Command renewalinfo checks ACME Renewal Information (RFC 9773) for a
// certificate file or a live TLS host.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/yilmazmurad/renewalinfo"
)

const defaultDirectory = "https://acme-v02.api.letsencrypt.org/directory"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "check":
		return runCheck(args[1:], stdout, stderr)
	case "certid":
		return runCertID(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}

const usage = `renewalinfo — RFC 9773 ACME Renewal Information

Usage:
  renewalinfo check [--directory URL] [--json] <cert.pem | host:port>
  renewalinfo certid <cert.pem>

Exit codes for check:
  0  renewal is not needed yet
  1  renew now
  2  error
`

func runCertID(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("certid", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: renewalinfo certid <cert.pem>")
		return 2
	}
	cert, err := loadPEMFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "renewalinfo: %v\n", err)
		return 2
	}
	id, err := renewalinfo.CertID(cert)
	if err != nil {
		fmt.Fprintf(stderr, "renewalinfo: %v\n", err)
		return 2
	}
	fmt.Fprintln(stdout, id)
	return 0
}

func runCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	directory := fs.String("directory", defaultDirectory, "ACME directory URL")
	jsonOut := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: renewalinfo check [--directory URL] [--json] <cert.pem | host:port>")
		return 2
	}

	cert, source, err := loadTarget(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "renewalinfo: %v\n", err)
		return 2
	}
	id, err := renewalinfo.CertID(cert)
	if err != nil {
		fmt.Fprintf(stderr, "renewalinfo: %v\n", err)
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	client := &renewalinfo.Client{}
	now := time.Now()
	endpoint, err := client.DiscoverEndpoint(ctx, *directory)
	var info *renewalinfo.Info
	if err == nil {
		info, err = client.Get(ctx, endpoint, cert)
	}

	var decision renewalinfo.Decision
	usedFallback := false
	if err != nil {
		if errors.Is(err, renewalinfo.ErrNotSupported) {
			decision = renewalinfo.Fallback(cert, now)
			usedFallback = true
		} else {
			fmt.Fprintf(stderr, "renewalinfo: %v\n", err)
			return 2
		}
	} else {
		decision = renewalinfo.Decide(info, cert, now)
	}

	report := checkReport{
		Source:         source,
		CertID:         id,
		Subject:        cert.Subject.String(),
		NotBefore:      cert.NotBefore,
		NotAfter:       cert.NotAfter,
		UsedFallback:   usedFallback || decision.UsedFallback,
		RenewNow:       decision.RenewNow,
		RenewalTime:    decision.RenewalTime,
		NextCheck:      decision.NextCheck,
		Reason:         decision.Reason,
		ExplanationURL: "",
	}
	if info != nil {
		report.WindowStart = info.SuggestedWindow.Start
		report.WindowEnd = info.SuggestedWindow.End
		report.ExplanationURL = info.ExplanationURL
		report.RetryAfter = info.RetryAfter.String()
	}

	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(stderr, "renewalinfo: %v\n", err)
			return 2
		}
	} else {
		printReport(stdout, report)
	}
	if decision.RenewNow {
		return 1
	}
	return 0
}

type checkReport struct {
	Source         string    `json:"source"`
	CertID         string    `json:"certID"`
	Subject        string    `json:"subject"`
	NotBefore      time.Time `json:"notBefore"`
	NotAfter       time.Time `json:"notAfter"`
	WindowStart    time.Time `json:"windowStart,omitempty"`
	WindowEnd      time.Time `json:"windowEnd,omitempty"`
	ExplanationURL string    `json:"explanationURL,omitempty"`
	RetryAfter     string    `json:"retryAfter,omitempty"`
	UsedFallback   bool      `json:"usedFallback"`
	RenewNow       bool      `json:"renewNow"`
	RenewalTime    time.Time `json:"renewalTime"`
	NextCheck      time.Time `json:"nextCheck"`
	Reason         string    `json:"reason"`
}

func printReport(w io.Writer, r checkReport) {
	fmt.Fprintf(w, "Source: %s\n", r.Source)
	fmt.Fprintf(w, "Subject: %s\n", r.Subject)
	fmt.Fprintf(w, "CertID: %s\n", r.CertID)
	fmt.Fprintf(w, "Validity: %s .. %s\n", formatTime(r.NotBefore), formatTime(r.NotAfter))
	if !r.WindowStart.IsZero() {
		fmt.Fprintf(w, "Window start: %s\n", formatTime(r.WindowStart))
		fmt.Fprintf(w, "Window end:   %s\n", formatTime(r.WindowEnd))
	}
	if r.ExplanationURL != "" {
		fmt.Fprintf(w, "Explanation: %s\n", r.ExplanationURL)
	}
	if r.RetryAfter != "" {
		fmt.Fprintf(w, "Retry-After: %s\n", r.RetryAfter)
	}
	if r.UsedFallback {
		fmt.Fprintln(w, "ARI: not available, using fallback heuristic")
	}
	if r.RenewNow {
		fmt.Fprintln(w, "Action: renew now")
	} else {
		fmt.Fprintf(w, "Action: wait until %s\n", formatTime(r.NextCheck))
	}
	fmt.Fprintf(w, "Reason: %s\n", r.Reason)
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return fmt.Sprintf("%s (local) / %s (UTC)", t.Local().Format(time.RFC3339), t.UTC().Format(time.RFC3339))
}

func loadTarget(arg string) (*x509.Certificate, string, error) {
	if st, err := os.Stat(arg); err == nil && !st.IsDir() {
		cert, err := loadPEMFile(arg)
		return cert, arg, err
	}
	cert, err := fetchTLSCertificate(arg)
	return cert, arg, err
}

func loadPEMFile(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseLeafPEM(data)
}

func parseLeafPEM(data []byte) (*x509.Certificate, error) {
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return nil, errors.New("no CERTIFICATE PEM block found")
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate: %w", err)
		}
		return cert, nil
	}
}

func fetchTLSCertificate(target string) (*x509.Certificate, error) {
	hostport, serverName, err := splitHostPort(target)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", hostport, &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true, // inspect the presented leaf even if the chain is untrusted
		MinVersion:         tls.VersionTLS12,
	})
	if err != nil {
		return nil, fmt.Errorf("tls dial %s: %w", hostport, err)
	}
	defer conn.Close()
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, errors.New("peer presented no certificates")
	}
	return certs[0], nil
}

func splitHostPort(target string) (hostport, serverName string, err error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", "", errors.New("empty host")
	}
	if host, port, splitErr := net.SplitHostPort(target); splitErr == nil {
		if host == "" || port == "" {
			return "", "", fmt.Errorf("invalid host:port %q", target)
		}
		return target, host, nil
	}
	if strings.Contains(target, "/") {
		return "", "", fmt.Errorf("certificate file not found: %s", target)
	}
	return net.JoinHostPort(target, "443"), target, nil
}
