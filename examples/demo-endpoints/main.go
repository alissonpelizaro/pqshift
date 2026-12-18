// Command demo-endpoints starts two local TLS servers to try `shorbreak probe`
// without touching anyone else's infrastructure:
//
//	go run ./examples/demo-endpoints
//	shorbreak probe tls localhost:8443 localhost:8444
//
// :8443 uses Go's defaults (X25519MLKEM768 hybrid key exchange, TLS 1.3).
// :8444 is a legacy terminator: classical P-256 only and TLS 1.0 still allowed.
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"time"
)

func cert(cn string, key crypto.Signer) tls.Certificate {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"Shorbreak demo"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		DNSNames:     []string{cn, "localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		log.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func serve(addr string, cfg *tls.Config) {
	srv := &http.Server{
		Addr:      addr,
		TLSConfig: cfg,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "negotiated %s\n", r.TLS.CurveID)
		}),
		ErrorLog:          log.New(discard{}, "", 0),
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Printf("listening on %s", addr)
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

func main() {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)

	go serve("127.0.0.1:8443", &tls.Config{
		Certificates: []tls.Certificate{cert("records.example.gov", ec)},
	})
	serve("127.0.0.1:8444", &tls.Config{
		Certificates:     []tls.Certificate{cert("legacy.example.gov", rk)},
		MinVersion:       tls.VersionTLS10,
		CurvePreferences: []tls.CurveID{tls.CurveP256},
	})
}
