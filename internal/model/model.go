// Package model defines the cryptographic inventory types shared by every
// scanner, policy and reporter.
package model

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// Severity orders findings by urgency.
type Severity int

const (
	SeverityInfo Severity = iota
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

var severityNames = []string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < 0 || int(s) >= len(severityNames) {
		return "unknown"
	}
	return severityNames[s]
}

// ParseSeverity accepts the lowercase names returned by String.
func ParseSeverity(v string) (Severity, error) {
	v = strings.ToLower(strings.TrimSpace(v))
	for i, n := range severityNames {
		if n == v {
			return Severity(i), nil
		}
	}
	if v == "none" || v == "never" {
		return SeverityCritical + 1, nil
	}
	return SeverityInfo, fmt.Errorf("unknown severity %q (use info, low, medium, high, critical or none)", v)
}

func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

func (s *Severity) UnmarshalText(b []byte) error {
	v, err := ParseSeverity(string(b))
	*s = v
	return err
}

// QuantumStatus classifies an algorithm against a cryptographically relevant
// quantum computer (CRQC).
type QuantumStatus string

const (
	// StatusVulnerable: broken by Shor's algorithm (RSA, DH, ECC).
	StatusVulnerable QuantumStatus = "vulnerable"
	// StatusWeakened: security margin reduced by Grover's algorithm.
	StatusWeakened QuantumStatus = "weakened"
	// StatusBroken: already insecure against classical attackers.
	StatusBroken QuantumStatus = "classically-broken"
	// StatusSafe: standardized post-quantum or adequately sized symmetric.
	StatusSafe QuantumStatus = "quantum-safe"
	// StatusHybrid: classical + post-quantum combination.
	StatusHybrid QuantumStatus = "hybrid"
	// StatusUnknown: the scanner could not determine the algorithm.
	StatusUnknown QuantumStatus = "unknown"
)

// Primitive follows the CycloneDX 1.6 cryptoProperties primitive enum.
type Primitive string

const (
	PrimitivePKE         Primitive = "pke"
	PrimitiveSignature   Primitive = "signature"
	PrimitiveKEM         Primitive = "kem"
	PrimitiveKeyAgree    Primitive = "key-agree"
	PrimitiveHash        Primitive = "hash"
	PrimitiveBlockCipher Primitive = "block-cipher"
	PrimitiveStream      Primitive = "stream-cipher"
	PrimitiveAE          Primitive = "ae"
	PrimitiveMAC         Primitive = "mac"
	PrimitiveKDF         Primitive = "kdf"
	PrimitiveCombiner    Primitive = "combiner"
	PrimitiveOther       Primitive = "other"
	PrimitiveUnknown     Primitive = "unknown"
)

// IsKeyEstablishment reports whether the primitive protects confidentiality
// of session keys, the class exposed to harvest-now-decrypt-later.
func (p Primitive) IsKeyEstablishment() bool {
	return p == PrimitiveKEM || p == PrimitiveKeyAgree || p == PrimitivePKE
}

// AssetType follows the CycloneDX 1.6 cryptoProperties assetType enum.
type AssetType string

const (
	AssetAlgorithm AssetType = "algorithm"
	AssetCert      AssetType = "certificate"
	AssetProtocol  AssetType = "protocol"
	AssetMaterial  AssetType = "related-crypto-material"
)

// Location points at the evidence for a finding.
type Location struct {
	Path     string `json:"path,omitempty"`
	Line     int    `json:"line,omitempty"`
	Column   int    `json:"column,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
	Snippet  string `json:"snippet,omitempty"`
}

func (l Location) String() string {
	switch {
	case l.Endpoint != "":
		return l.Endpoint
	case l.Line > 0:
		return fmt.Sprintf("%s:%d", l.Path, l.Line)
	default:
		return l.Path
	}
}

// CertInfo describes an X.509 certificate.
type CertInfo struct {
	Subject            string `json:"subject"`
	Issuer             string `json:"issuer"`
	NotBefore          string `json:"notBefore"`
	NotAfter           string `json:"notAfter"`
	SignatureAlgorithm string `json:"signatureAlgorithm"`
	PublicKeyAlgorithm string `json:"publicKeyAlgorithm"`
	PublicKeySize      int    `json:"publicKeySize,omitempty"`
	IsCA               bool   `json:"isCA,omitempty"`
	SelfSigned         bool   `json:"selfSigned,omitempty"`
	SerialNumber       string `json:"serialNumber,omitempty"`
}

// ProtocolInfo describes a negotiated or configured protocol.
type ProtocolInfo struct {
	Name          string   `json:"name"`
	Version       string   `json:"version,omitempty"`
	KeyExchanges  []string `json:"keyExchanges,omitempty"`
	HostKeys      []string `json:"hostKeys,omitempty"`
	CipherSuites  []string `json:"cipherSuites,omitempty"`
	Negotiated    string   `json:"negotiated,omitempty"`
	PQSupported   []string `json:"pqSupported,omitempty"`
	ClassicalOnly bool     `json:"classicalOnly,omitempty"`
}

// LibraryInfo describes a cryptographic dependency.
type LibraryInfo struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	PQC       string `json:"pqc,omitempty"`
}

// RiskInfo is the prioritization result for a finding.
type RiskInfo struct {
	Score          int      `json:"score"`
	Priority       string   `json:"priority"`
	AtRiskNow      bool     `json:"atRiskNow"`
	Exposure       string   `json:"exposure,omitempty"`
	Data           []string `json:"data,omitempty"`
	RetentionYears int      `json:"retentionYears,omitempty"`
	Effort         string   `json:"effort,omitempty"`
	Factors        []string `json:"factors,omitempty"`
	ContextMatched bool     `json:"contextMatched"`
}

// Finding is one cryptographic asset observed at one location.
type Finding struct {
	ID          string        `json:"id"`
	RuleID      string        `json:"ruleId"`
	Engine      string        `json:"engine"`
	AssetType   AssetType     `json:"assetType"`
	Algorithm   string        `json:"algorithm"`
	Family      string        `json:"family,omitempty"`
	Primitive   Primitive     `json:"primitive"`
	KeySize     int           `json:"keySize,omitempty"`
	Curve       string        `json:"curve,omitempty"`
	Parameter   string        `json:"parameter,omitempty"`
	Function    string        `json:"function,omitempty"`
	Status      QuantumStatus `json:"quantumStatus"`
	Severity    Severity      `json:"severity"`
	Confidence  string        `json:"confidence"`
	Title       string        `json:"title"`
	Message     string        `json:"message"`
	Remediation string        `json:"remediation,omitempty"`
	Deadline    string        `json:"deadline,omitempty"`
	OID         string        `json:"oid,omitempty"`
	Location    Location      `json:"location"`
	Certificate *CertInfo     `json:"certificate,omitempty"`
	Protocol    *ProtocolInfo `json:"protocol,omitempty"`
	Library     *LibraryInfo  `json:"library,omitempty"`
	Risk        *RiskInfo     `json:"risk,omitempty"`
	Tags        []string      `json:"tags,omitempty"`
	Category    string        `json:"category"`
	Baselined   bool          `json:"baselined,omitempty"`
	Suppressed  bool          `json:"suppressed,omitempty"`
}

// Category is a stable finding class used for SARIF rules and documentation.
type Category struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Severity    Severity `json:"defaultSeverity"`
}

// Categories lists every finding class in ID order.
var Categories = []Category{
	{"PQS000", "quantum-safe", "Quantum-safe cryptography", "Standardized post-quantum or hybrid algorithm, or symmetric cryptography with adequate margin. Recorded in the inventory.", SeverityInfo},
	{"PQS001", "quantum-vulnerable-key-exchange", "Quantum-vulnerable key establishment", "RSA, Diffie-Hellman or elliptic-curve key establishment. Traffic recorded today can be decrypted once a cryptographically relevant quantum computer exists (harvest now, decrypt later).", SeverityHigh},
	{"PQS002", "quantum-vulnerable-signature", "Quantum-vulnerable signature", "RSA, DSA, ECDSA or EdDSA signatures or keys whose usage could not be narrowed. A quantum computer can forge them (trust now, forge later).", SeverityMedium},
	{"PQS003", "quantum-vulnerable-certificate", "Certificate with a quantum-vulnerable key", "X.509 certificate whose public key and signature are classical. Plan reissuance with ML-DSA or composite certificates.", SeverityMedium},
	{"PQS004", "quantum-vulnerable-key-material", "Quantum-vulnerable key material", "Private keys, public keys, SSH keys or CSRs that use classical algorithms.", SeverityMedium},
	{"PQS005", "classically-broken-algorithm", "Classically broken algorithm", "MD5, SHA-1, DES, 3DES, RC4 or keys below 112-bit security. Insecure today, independent of quantum computing.", SeverityCritical},
	{"PQS006", "legacy-protocol-version", "Legacy protocol version", "SSL 3.0, TLS 1.0 or TLS 1.1 enabled.", SeverityCritical},
	{"PQS007", "post-quantum-default-disabled", "Post-quantum default disabled", "Configuration that turns off a hybrid post-quantum key exchange the platform would otherwise use (Go CurvePreferences, GODEBUG tlsmlkem=0, OpenSSH KexAlgorithms removals).", SeverityHigh},
	{"PQS008", "classical-fallback", "Classical fallback", "Classical key exchange offered next to a post-quantum hybrid, or WireGuard with a pre-shared key. Acceptable during transition; remove once clients support the hybrid.", SeverityLow},
	{"PQS009", "library-without-pqc", "Library without post-quantum support", "Dependency that exposes only classical public-key algorithms, or a version that predates its post-quantum support.", SeverityLow},
	{"PQS010", "unverified-default-key-exchange", "Key exchange left to library defaults", "TLS or SSH endpoint configured without explicit groups. Post-quantum support depends on the OpenSSL or OpenSSH version deployed.", SeverityLow},
	{"PQS011", "below-cnsa-2.0-parameters", "Below CNSA 2.0 parameters", "Quantum-safe algorithm whose parameter set does not meet CNSA 2.0 (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512).", SeverityLow},
}

// CategoryByID returns the category with the given ID.
func CategoryByID(id string) Category {
	for _, c := range Categories {
		if c.ID == id {
			return c
		}
	}
	return Categories[0]
}

// Classify assigns the finding category from status, primitive and tags.
func (f *Finding) Classify() string {
	switch {
	case f.HasTag("disables-pq-default"):
		return "PQS007"
	case f.Library != nil:
		if f.Library.PQC == "no" || f.Library.PQC == "upgrade-required" {
			return "PQS009"
		}
		return "PQS000"
	case f.Status == StatusBroken && f.AssetType == AssetProtocol:
		return "PQS006"
	case f.Status == StatusBroken, f.HasTag("below-112-bit"):
		return "PQS005"
	case f.HasTag("classical-fallback"), f.HasTag("psk-mitigated"):
		return "PQS008"
	case f.HasTag("below-cnsa-parameters"), f.Status == StatusWeakened && f.Severity > SeverityInfo:
		return "PQS011"
	case f.HasTag("keystore"):
		return "PQS004"
	case f.Status == StatusUnknown:
		return "PQS010"
	case f.Status == StatusVulnerable && f.AssetType == AssetCert:
		return "PQS003"
	case f.Status == StatusVulnerable && f.AssetType == AssetMaterial:
		return "PQS004"
	case f.Status == StatusVulnerable && (f.Primitive == PrimitiveKEM || f.Primitive == PrimitiveKeyAgree ||
		(f.Primitive == PrimitivePKE && (f.Function == "encrypt" || f.Function == "decrypt" || f.Function == "wrap"))):
		return "PQS001"
	case f.Status == StatusVulnerable:
		return "PQS002"
	}
	return "PQS000"
}

// IsQuantumSafe reports whether the asset needs no post-quantum migration.
func (f *Finding) IsQuantumSafe() bool {
	return f.Status == StatusSafe || f.Status == StatusHybrid
}

// IsPublicKey reports whether the asset is asymmetric cryptography, the scope
// of the post-quantum migration.
func (f *Finding) IsPublicKey() bool {
	switch f.Primitive {
	case PrimitivePKE, PrimitiveSignature, PrimitiveKEM, PrimitiveKeyAgree, PrimitiveCombiner:
		return true
	}
	return f.AssetType == AssetCert || f.AssetType == AssetProtocol
}

// HasTag reports whether the finding carries tag t.
func (f *Finding) HasTag(t string) bool {
	for _, x := range f.Tags {
		if x == t {
			return true
		}
	}
	return false
}

// AddTag appends t once.
func (f *Finding) AddTag(t string) {
	if !f.HasTag(t) {
		f.Tags = append(f.Tags, t)
	}
}

// Fingerprint computes a line-independent identity so baselines survive
// unrelated edits. occurrence disambiguates identical snippets in one file.
func Fingerprint(ruleID, path, snippet, algorithm string, occurrence int) string {
	norm := strings.Join(strings.Fields(snippet), " ")
	h := sha256.Sum256([]byte(fmt.Sprintf("v1|%s|%s|%s|%s|%d", ruleID, path, norm, algorithm, occurrence)))
	return hex.EncodeToString(h[:])[:16]
}

// Display returns a compact human label such as "RSA-2048" or "ECDSA P-256".
func (f *Finding) Display() string {
	name := f.Algorithm
	switch {
	case f.KeySize > 0 && !strings.Contains(name, fmt.Sprint(f.KeySize)):
		name = fmt.Sprintf("%s-%d", name, f.KeySize)
	case f.Curve != "" && !strings.Contains(name, f.Curve):
		name = fmt.Sprintf("%s %s", name, f.Curve)
	}
	return name
}
