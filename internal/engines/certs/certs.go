// Package certs inventories X.509 certificates, CSRs, public and private keys
// (PEM, DER, OpenSSH) and keystores found on disk or embedded in files.
package certs

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/alissonpelizaro/shorbreak/internal/kb"
	"github.com/alissonpelizaro/shorbreak/internal/model"
	"github.com/alissonpelizaro/shorbreak/internal/scanner"
)

// Engine scans files for key material.
type Engine struct{}

func New() *Engine { return &Engine{} }

func (e *Engine) Name() string { return "certs" }

var derExt = map[string]bool{".der": true, ".cer": true, ".crt": true}
var keystoreExt = map[string]string{".p12": "PKCS#12", ".pfx": "PKCS#12", ".jks": "JKS", ".keystore": "JKS", ".bks": "BKS"}
var sshPubNames = map[string]bool{"authorized_keys": true, "known_hosts": true}

func (e *Engine) Wants(f *scanner.File) bool {
	// PEM blocks hide anywhere (YAML, source, env files), so every file under
	// the size cap is a candidate; the PEM marker check is cheap.
	return f.Size <= 4<<20
}

var pemMarker = []byte("-----BEGIN ")

func (e *Engine) Scan(f *scanner.File, emit scanner.Emitter) error {
	ext := f.Ext()
	if kind, ok := keystoreExt[ext]; ok {
		emit(keystoreFinding(f, kind))
		return nil
	}
	data, err := f.Content()
	if err != nil {
		return err
	}
	if bytes.Contains(data, pemMarker) {
		scanPEM(f, data, emit)
		return nil
	}
	if derExt[ext] {
		if c, err := x509.ParseCertificate(data); err == nil {
			emit(certFinding(f, c, 0))
		}
		return nil
	}
	if ext == ".pub" || sshPubNames[f.Base()] {
		scanSSHPublic(f, data, emit)
	}
	return nil
}

func scanPEM(f *scanner.File, data []byte, emit scanner.Emitter) {
	rest := data
	offset := 0
	for {
		i := bytes.Index(rest, pemMarker)
		if i < 0 {
			return
		}
		block, next := pem.Decode(rest[i:])
		line := 1 + bytes.Count(data[:offset+i], []byte("\n"))
		consumed := len(rest[i:]) - len(next)
		if block == nil {
			block, consumed = decodeEmbedded(rest[i:])
		}
		if block == nil {
			consumed = len(pemMarker)
		} else if fd, ok := pemFinding(f, block, line); ok {
			emit(fd)
		}
		offset += i + consumed
		rest = data[offset:]
	}
}

var pemEnd = []byte("-----END ")

// decodeEmbedded handles PEM blocks that pem.Decode rejects because they are
// indented (YAML block scalars) or carry escaped newlines (JSON, env files).
func decodeEmbedded(b []byte) (*pem.Block, int) {
	end := bytes.Index(b, pemEnd)
	if end < 0 {
		return nil, 0
	}
	tail := bytes.Index(b[end+len(pemEnd):], []byte("-----"))
	if tail < 0 {
		return nil, 0
	}
	n := end + len(pemEnd) + tail + len("-----")
	chunk := bytes.ReplaceAll(b[:n], []byte(`\r\n`), []byte("\n"))
	chunk = bytes.ReplaceAll(chunk, []byte(`\n`), []byte("\n"))
	var clean bytes.Buffer
	for _, l := range bytes.Split(chunk, []byte("\n")) {
		clean.Write(bytes.Trim(l, " \t\r\"'"))
		clean.WriteByte('\n')
	}
	block, _ := pem.Decode(clean.Bytes())
	return block, n
}

func pemFinding(f *scanner.File, b *pem.Block, line int) (model.Finding, bool) {
	switch b.Type {
	case "CERTIFICATE", "TRUSTED CERTIFICATE":
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return model.Finding{}, false
		}
		return certFinding(f, c, line), true
	case "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST":
		csr, err := x509.ParseCertificateRequest(b.Bytes)
		if err != nil {
			return model.Finding{}, false
		}
		fd := keyFinding(f, csr.PublicKey, line, "certificate request", "certs.csr")
		return fd, fd.Algorithm != ""
	case "PUBLIC KEY":
		k, err := x509.ParsePKIXPublicKey(b.Bytes)
		if err != nil {
			return model.Finding{}, false
		}
		fd := keyFinding(f, k, line, "public key", "certs.public-key")
		return fd, fd.Algorithm != ""
	case "RSA PUBLIC KEY":
		k, err := x509.ParsePKCS1PublicKey(b.Bytes)
		if err != nil {
			return model.Finding{}, false
		}
		return keyFinding(f, k, line, "public key", "certs.public-key"), true
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
		if err != nil {
			return model.Finding{}, false
		}
		return privFinding(f, k, line), true
	case "RSA PRIVATE KEY":
		if _, encrypted := b.Headers["DEK-Info"]; encrypted {
			return named(f, "RSA", line, "private key", "certs.private-key"), true
		}
		k, err := x509.ParsePKCS1PrivateKey(b.Bytes)
		if err != nil {
			return model.Finding{}, false
		}
		return privFinding(f, k, line), true
	case "EC PRIVATE KEY":
		if _, encrypted := b.Headers["DEK-Info"]; encrypted {
			return named(f, "EC", line, "private key", "certs.private-key"), true
		}
		k, err := x509.ParseECPrivateKey(b.Bytes)
		if err != nil {
			return model.Finding{}, false
		}
		return privFinding(f, k, line), true
	case "DSA PRIVATE KEY":
		return named(f, "DSA", line, "private key", "certs.private-key"), true
	case "ENCRYPTED PRIVATE KEY":
		fd := named(f, "unknown", line, "encrypted private key", "certs.private-key")
		return fd, true
	case "OPENSSH PRIVATE KEY":
		raw := pem.EncodeToMemory(b)
		k, err := ssh.ParseRawPrivateKey(raw)
		var pmErr *ssh.PassphraseMissingError
		switch {
		case err == nil:
			return privFinding(f, k, line), true
		case errors.As(err, &pmErr) && pmErr.PublicKey != nil:
			fd := sshKeyFinding(f, pmErr.PublicKey, line)
			fd.AssetType = model.AssetMaterial
			fd.Function = "key"
			fd.AddTag("private-key")
			fd.Title = scanner.DefaultTitle(&fd)
			fd.Title = strings.Replace(fd.Title, "key material", "SSH private key", 1)
			return fd, true
		}
	}
	return model.Finding{}, false
}

func named(f *scanner.File, alg string, line int, what, rule string) model.Finding {
	fd := model.Finding{RuleID: rule, Engine: "certs", AssetType: model.AssetMaterial,
		Function: "key", Confidence: "medium", Location: loc(f, line)}
	if m := kb.Default().Normalize(alg); m != nil {
		fd = scanner.New(m, "certs", rule, loc(f, line))
		fd.AssetType = model.AssetMaterial
		fd.Function = "key"
	} else {
		fd.Algorithm, fd.Status, fd.Primitive = "unknown", model.StatusUnknown, model.PrimitiveUnknown
	}
	if strings.Contains(what, "private") {
		fd.AddTag("private-key")
	}
	fd.Title = fd.Display() + " " + what
	return fd
}

func loc(f *scanner.File, line int) model.Location {
	return model.Location{Path: f.Path, Line: line}
}

// keyParams returns algorithm name, key size and curve of a crypto public or
// private key.
func keyParams(k any) (alg string, size int, curve string) {
	switch key := k.(type) {
	case *rsa.PublicKey:
		return "RSA", key.N.BitLen(), ""
	case *rsa.PrivateKey:
		return "RSA", key.N.BitLen(), ""
	case *ecdsa.PublicKey:
		return "EC", 0, kb.CanonicalCurve(key.Curve.Params().Name)
	case *ecdsa.PrivateKey:
		return "EC", 0, kb.CanonicalCurve(key.Curve.Params().Name)
	case ed25519.PublicKey, ed25519.PrivateKey, *ed25519.PrivateKey:
		return "Ed25519", 0, "Curve25519"
	case *mldsa.PublicKey:
		return key.Parameters().String(), 0, ""
	case *mldsa.PrivateKey:
		return key.PublicKey().Parameters().String(), 0, ""
	}
	name := fmt.Sprintf("%T", k)
	switch {
	case strings.Contains(name, "mldsa"):
		return "ML-DSA", 0, ""
	case strings.Contains(name, "mlkem"):
		return "ML-KEM", 0, ""
	case strings.Contains(name, "ecdh"):
		return "ECDH", 0, ""
	case strings.Contains(name, "dsa"):
		return "DSA", 0, ""
	}
	return "", 0, ""
}

func keyFinding(f *scanner.File, k any, line int, what, rule string) model.Finding {
	alg, size, curve := keyParams(k)
	if alg == "" {
		return model.Finding{}
	}
	m := kb.Default().Normalize(alg)
	if m == nil {
		return model.Finding{}
	}
	m.Function = "key"
	fd := scanner.New(m, "certs", rule, loc(f, line))
	fd.AssetType = model.AssetMaterial
	fd.KeySize, fd.Curve = size, curve
	fd.Title = fd.Display() + " " + what
	return fd
}

func privFinding(f *scanner.File, k any, line int) model.Finding {
	fd := keyFinding(f, k, line, "private key", "certs.private-key")
	if fd.Algorithm == "" {
		fd = named(f, "unknown", line, "private key", "certs.private-key")
	}
	fd.AddTag("private-key")
	return fd
}

func certFinding(f *scanner.File, c *x509.Certificate, line int) model.Finding {
	alg, size, curve := keyParams(c.PublicKey)
	if alg == "" {
		alg = c.PublicKeyAlgorithm.String()
	}
	m := kb.Default().Normalize(alg)
	if m == nil {
		m = kb.Default().Normalize("RSA")
	}
	m.Function = "sign"
	fd := scanner.New(m, "certs", "certs.x509-certificate", loc(f, line))
	fd.AssetType = model.AssetCert
	fd.KeySize, fd.Curve = size, curve
	if curve == "" && m.Algorithm.Curve != "" {
		fd.Curve = m.Algorithm.Curve
	}
	sig := c.SignatureAlgorithm.String()
	fd.Certificate = &model.CertInfo{
		Subject:            c.Subject.String(),
		Issuer:             c.Issuer.String(),
		NotBefore:          c.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:           c.NotAfter.UTC().Format(time.RFC3339),
		SignatureAlgorithm: sig,
		PublicKeyAlgorithm: fd.Display(),
		PublicKeySize:      size,
		IsCA:               c.IsCA,
		SelfSigned:         bytes.Equal(c.RawIssuer, c.RawSubject),
		SerialNumber:       c.SerialNumber.Text(16),
	}
	cn := c.Subject.CommonName
	if cn == "" {
		cn = c.Subject.String()
	}
	if cn == "" {
		cn = "certificate"
	}
	fd.Title = fmt.Sprintf("Certificate %q (%s)", cn, fd.Display())
	if c.IsCA {
		fd.AddTag("ca")
	}
	if strings.Contains(strings.ToUpper(sig), "SHA1") || strings.Contains(strings.ToUpper(sig), "MD5") {
		fd.AddTag("weak-signature-hash")
	}
	if time.Now().After(c.NotAfter) {
		fd.AddTag("expired")
	}
	return fd
}

func sshKeyFinding(f *scanner.File, pk ssh.PublicKey, line int) model.Finding {
	t := pk.Type()
	alg := t
	size := 0
	if cpk, ok := pk.(ssh.CryptoPublicKey); ok {
		var curve string
		alg, size, curve = keyParams(cpk.CryptoPublicKey())
		_ = curve
	}
	m := kb.Default().Normalize(alg)
	if m == nil {
		m = kb.Default().Normalize(t)
	}
	if m == nil {
		return model.Finding{}
	}
	m.Function = "key"
	fd := scanner.New(m, "certs", "certs.ssh-key", loc(f, line))
	fd.AssetType = model.AssetMaterial
	fd.KeySize = size
	if c := kb.CanonicalCurve(t); c != "" {
		fd.Curve = c
	}
	fd.Parameter = t
	fd.Title = fd.Display() + " SSH key"
	return fd
}

func scanSSHPublic(f *scanner.File, data []byte, emit scanner.Emitter) {
	for i, ln := range strings.Split(string(data), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		// known_hosts lines start with the host pattern.
		fields := strings.Fields(ln)
		candidates := []string{ln}
		if len(fields) >= 3 {
			candidates = append(candidates, strings.Join(fields[1:], " "))
		}
		for _, c := range candidates {
			pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(c))
			if err == nil {
				if fd := sshKeyFinding(f, pk, i+1); fd.Algorithm != "" {
					emit(fd)
				}
				break
			}
		}
	}
}

func keystoreFinding(f *scanner.File, kind string) model.Finding {
	fd := model.Finding{
		RuleID: "certs.keystore", Engine: "certs", AssetType: model.AssetMaterial,
		Algorithm: "unknown", Primitive: model.PrimitiveUnknown, Function: "key",
		Status: model.StatusUnknown, Confidence: "low", Location: loc(f, 0),
		Title:   kind + " keystore",
		Message: "Keystore found. Its entries are usually RSA or ECDSA keys and certificates; inventory them with keytool or openssl.",
	}
	fd.Parameter = kind
	fd.AddTag("keystore")
	return fd
}
