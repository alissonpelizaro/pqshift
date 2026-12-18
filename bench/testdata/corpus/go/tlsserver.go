package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	ed "crypto/ed25519"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"

	"github.com/golang-jwt/jwt/v5"
)

// note: rsa.GenerateKey(rand.Reader, 1024) in a comment is not reported.
const note = "rsa.GenerateKey is only mentioned in this string"

func keys() {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048) // expect: RSA
	_ = rk
	ek, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader) // expect: ECDSA
	_ = ek
	_, priv, _ := ed.GenerateKey(rand.Reader) // expect: Ed25519
	_ = priv
	x, _ := ecdh.X25519().GenerateKey(rand.Reader) // expect: X25519
	_ = x
	dk, _ := mlkem.GenerateKey768() // expect: ML-KEM-768
	_ = dk
	sum := md5.Sum([]byte("cache-key")) // expect: MD5
	_ = sum
}

func sign(k *rsa.PrivateKey, digest []byte) ([]byte, error) {
	return rsa.SignPSS(rand.Reader, k, 0, digest, nil) // expect: RSA
}

func token(claims jwt.MapClaims) *jwt.Token {
	return jwt.NewWithClaims(jwt.SigningMethodES256, claims) // expect: ECDSA
}

func serverConfig() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.CurveP256, tls.X25519}, // expect: ECDH, X25519
	}
}

func main() {}
