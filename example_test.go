package renewalinfo_test

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/rand"
	"os"
	"time"

	"github.com/yilmazmurad/renewalinfo"
)

func ExampleCertID() {
	pemBytes, err := os.ReadFile("testdata/rfc9773-example.pem")
	if err != nil {
		panic(err)
	}
	block, _ := pem.Decode(pemBytes)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		panic(err)
	}
	id, err := renewalinfo.CertID(cert)
	if err != nil {
		panic(err)
	}
	fmt.Println(id)
	// Output:
	// aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE
}

func ExampleParseCertID() {
	aki, serial, err := renewalinfo.ParseCertID("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE")
	if err != nil {
		panic(err)
	}
	fmt.Printf("%x\n%x\n", aki, serial)
	// Output:
	// 69885b6b87464041e1b37b847ba0ae2cde01c8d4
	// 0087654321
}

func ExampleWindow_RenewalTime() {
	w := renewalinfo.Window{
		Start: time.Date(2026, 1, 2, 4, 0, 0, 0, time.UTC),
		End:   time.Date(2026, 1, 3, 4, 0, 0, 0, time.UTC),
	}
	rnd := rand.New(rand.NewSource(1))
	fmt.Println(w.RenewalTime(rnd).UTC().Format(time.RFC3339))
	// Output:
	// 2026-01-02T20:33:11Z
}

func ExampleReplacesField() {
	pemBytes, err := os.ReadFile("testdata/rfc9773-example.pem")
	if err != nil {
		panic(err)
	}
	block, _ := pem.Decode(pemBytes)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		panic(err)
	}
	replaces, err := renewalinfo.ReplacesField(cert)
	if err != nil {
		panic(err)
	}
	fmt.Println(replaces)
	// Output:
	// aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE
}
