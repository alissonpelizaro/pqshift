package negatives

import (
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"strings"
)

// rsaKeysTotal counts RSA keys reported by agents. It is a metric name, not a
// key, and ECDSA/ECDH appear here only as words.
var rsaKeysTotal = 0

func label(alg string) string {
	if strings.EqualFold(alg, "ecdsa") {
		return "Elliptic curve signatures"
	}
	return fmt.Sprintf("%s (tracked)", alg)
}

func digest(b []byte) [32]byte { return sha256.Sum256(b) } // expect: SHA-256

func describeGroup(id tls.CurveID) string {
	switch id {
	case tls.CurveP256:
		return "P-256"
	}
	if id == tls.X25519 {
		return "X25519"
	}
	return "other"
}
