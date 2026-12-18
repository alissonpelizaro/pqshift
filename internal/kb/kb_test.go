package kb

import "testing"

func TestNormalize(t *testing.T) {
	cases := []struct {
		raw, alg  string
		size      int
		curve     string
		hash, fn  string
		wantMatch bool
	}{
		{raw: "RSA", alg: "RSA", wantMatch: true},
		{raw: "rsa2048", alg: "RSA", size: 2048, wantMatch: true},
		{raw: "RSA-4096", alg: "RSA", size: 4096, wantMatch: true},
		{raw: "SHA256withRSA", alg: "RSA", hash: "SHA-256", fn: "sign", wantMatch: true},
		{raw: "SHA256withECDSA", alg: "ECDSA", hash: "SHA-256", fn: "sign", wantMatch: true},
		{raw: "ES256", alg: "ECDSA", curve: "P-256", wantMatch: true},
		{raw: "prime256v1", alg: "EC", curve: "P-256", wantMatch: true},
		{raw: "secp384r1", alg: "EC", curve: "P-384", wantMatch: true},
		{raw: "X25519", alg: "X25519", wantMatch: true},
		{raw: "x25519mlkem768", alg: "X25519MLKEM768", wantMatch: true},
		{raw: "SecP256r1MLKEM768", alg: "SecP256r1MLKEM768", wantMatch: true},
		{raw: "mlkem768x25519-sha256", alg: "X25519MLKEM768", wantMatch: true},
		{raw: "ML-KEM-1024", alg: "ML-KEM-1024", wantMatch: true},
		{raw: "Kyber768", alg: "ML-KEM-768", wantMatch: true},
		{raw: "ML-DSA-65", alg: "ML-DSA-65", wantMatch: true},
		{raw: "Dilithium3", alg: "ML-DSA-65", wantMatch: true},
		{raw: "modp2048", alg: "DH", size: 2048, wantMatch: true},
		{raw: "ffdhe3072", alg: "DH", size: 3072, wantMatch: true},
		{raw: "DESede", alg: "3DES", wantMatch: true},
		{raw: "des-ede3-cbc", alg: "3DES", wantMatch: true},
		{raw: "DES", alg: "DES", wantMatch: true},
		{raw: "bf-cbc", alg: "Blowfish", wantMatch: true},
		{raw: "HS256", alg: "HMAC", wantMatch: true},
		{raw: "AES/GCM/NoPadding", alg: "AES", wantMatch: true},
		{raw: "sha1", alg: "SHA-1", wantMatch: true},
		{raw: "Ed25519", alg: "Ed25519", wantMatch: true},
		{raw: "banana", wantMatch: false},
	}
	b := Default()
	for _, c := range cases {
		m := b.Normalize(c.raw)
		if !c.wantMatch {
			if m != nil {
				t.Errorf("Normalize(%q) = %s, want no match", c.raw, m.Algorithm.Name)
			}
			continue
		}
		if m == nil {
			t.Errorf("Normalize(%q) = nil, want %s", c.raw, c.alg)
			continue
		}
		if m.Algorithm.Name != c.alg {
			t.Errorf("Normalize(%q).Algorithm = %s, want %s", c.raw, m.Algorithm.Name, c.alg)
		}
		if c.size != 0 && m.KeySize != c.size {
			t.Errorf("Normalize(%q).KeySize = %d, want %d", c.raw, m.KeySize, c.size)
		}
		if c.curve != "" && m.Curve != c.curve {
			t.Errorf("Normalize(%q).Curve = %q, want %q", c.raw, m.Curve, c.curve)
		}
		if c.hash != "" && m.Hash != c.hash {
			t.Errorf("Normalize(%q).Hash = %q, want %q", c.raw, m.Hash, c.hash)
		}
		if c.fn != "" && m.Function != c.fn {
			t.Errorf("Normalize(%q).Function = %q, want %q", c.raw, m.Function, c.fn)
		}
	}
}

func TestCatalogIntegrity(t *testing.T) {
	b := Default()
	seen := map[string]bool{}
	for _, a := range b.SortedAlgorithms() {
		if seen[a.Name] {
			t.Errorf("duplicate algorithm %s", a.Name)
		}
		seen[a.Name] = true
		if a.Status == "" || a.Primitive == "" || a.Description == "" {
			t.Errorf("%s: status, primitive and description are required", a.Name)
		}
		if a.Status == "vulnerable" && a.Replacement == "" {
			t.Errorf("%s: vulnerable algorithms need a replacement", a.Name)
		}
	}
}

func TestLibraryLookup(t *testing.T) {
	b := Default()
	if l := b.Library("pypi", "cryptography"); l == nil || l.PQC == "" {
		t.Fatal("pypi/cryptography missing")
	}
	if l := b.Library("go", "github.com/cloudflare/circl/kem/mlkem"); l == nil {
		t.Error("go module prefix lookup failed for circl subpackage")
	}
	if r := b.Runtime("go"); r == nil || r.PQCSince == "" {
		t.Error("go runtime entry missing pqcSince")
	}
}

func TestClassicalBits(t *testing.T) {
	cases := []struct {
		family string
		size   int
		curve  string
		want   int
	}{
		{"RSA", 1024, "", 80},
		{"RSA", 2048, "", 112},
		{"RSA", 3072, "", 128},
		{"ECDSA", 0, "P-256", 128},
		{"ECDSA", 0, "P-384", 192},
	}
	for _, c := range cases {
		if got := ClassicalBits(c.family, c.size, c.curve); got != c.want {
			t.Errorf("ClassicalBits(%s, %d, %s) = %d, want %d", c.family, c.size, c.curve, got, c.want)
		}
	}
}
