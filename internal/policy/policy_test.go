package policy

import (
	"testing"

	"github.com/alissonpelizaro/shorbreak/internal/kb"
	"github.com/alissonpelizaro/shorbreak/internal/model"
	"github.com/alissonpelizaro/shorbreak/internal/scanner"
)

func finding(raw, fn string, size int) model.Finding {
	m := kb.Default().Normalize(raw)
	if fn != "" {
		m.Function = fn
	}
	f := scanner.New(m, "test", "test.rule", model.Location{Path: "x"})
	if size > 0 {
		f.KeySize = size
	}
	return f
}

func TestSeverities(t *testing.T) {
	cases := []struct {
		name    string
		f       model.Finding
		profile Profile
		want    model.Severity
	}{
		{"3DES is already disallowed", finding("3DES", "encrypt", 0), NISTIR8547, model.SeverityCritical},
		{"RSA-1024 is below 112 bits", finding("RSA", "keygen", 1024), NISTIR8547, model.SeverityCritical},
		{"ECDH key agreement is harvestable", finding("ECDH", "key-agree", 0), NISTIR8547, model.SeverityHigh},
		{"RSA-3072 signature", finding("RSA", "sign", 3072), NISTIR8547, model.SeverityMedium},
		{"ML-KEM-768 is safe", finding("ML-KEM-768", "encapsulate", 0), NISTIR8547, model.SeverityInfo},
		{"hybrid is safe", finding("X25519MLKEM768", "key-agree", 0), NISTIR8547, model.SeverityInfo},
		{"ML-KEM-768 is below CNSA 2.0", finding("ML-KEM-768", "encapsulate", 0), CNSA20, model.SeverityLow},
		{"ML-KEM-1024 meets CNSA 2.0", finding("ML-KEM-1024", "encapsulate", 0), CNSA20, model.SeverityInfo},
		{"SHA-256 is below CNSA 2.0", finding("SHA-256", "digest", 0), CNSA20, model.SeverityLow},
		{"SHA-384 meets CNSA 2.0", finding("SHA-384", "digest", 0), CNSA20, model.SeverityInfo},
		{"SHA-256 is fine under NIST", finding("SHA-256", "digest", 0), NISTIR8547, model.SeverityInfo},
	}
	for _, c := range cases {
		f := c.f
		Apply(&f, c.profile)
		if f.Severity != c.want {
			t.Errorf("%s: severity %s, want %s", c.name, f.Severity, c.want)
		}
		if f.Severity > model.SeverityInfo && f.Deadline == "" {
			t.Errorf("%s: missing deadline", c.name)
		}
	}
}

func TestDisablesPQDefaultIsHigh(t *testing.T) {
	f := finding("X25519", "key-agree", 0)
	f.AddTag("disables-pq-default")
	Apply(&f, NISTIR8547)
	if f.Severity != model.SeverityHigh {
		t.Errorf("severity %s, want high", f.Severity)
	}
}

func TestParseProfile(t *testing.T) {
	if p, err := ParseProfile(""); err != nil || p != NISTIR8547 {
		t.Errorf("default profile = %q, %v", p, err)
	}
	if p, err := ParseProfile("CNSA-2.0"); err != nil || p != CNSA20 {
		t.Errorf("CNSA-2.0 = %q, %v", p, err)
	}
	if _, err := ParseProfile("fips-9000"); err == nil {
		t.Error("unknown profile accepted")
	}
}
