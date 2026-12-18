// Package policy assigns severity, deadlines and guidance to findings under a
// compliance profile.
package policy

import (
	"fmt"
	"sort"
	"strings"

	"github.com/alissonpelizaro/shorbreak/internal/kb"
	"github.com/alissonpelizaro/shorbreak/internal/model"
)

// Profile identifies a compliance baseline.
type Profile string

const (
	NISTIR8547 Profile = "nist-ir-8547"
	CNSA20     Profile = "cnsa-2.0"
)

// Profiles lists supported profiles with descriptions.
var Profiles = map[Profile]string{
	NISTIR8547: "NIST IR 8547 transition: quantum-vulnerable public-key algorithms deprecated after 2030 (112-bit) and disallowed after 2035.",
	CNSA20:     "NSA CNSA 2.0 for National Security Systems: ML-KEM-1024, ML-DSA-87, LMS/XMSS, AES-256 and SHA-384/512 only.",
}

// ParseProfile validates a profile name.
func ParseProfile(s string) (Profile, error) {
	p := Profile(strings.ToLower(strings.TrimSpace(s)))
	if p == "" {
		return NISTIR8547, nil
	}
	if _, ok := Profiles[p]; !ok {
		names := make([]string, 0, len(Profiles))
		for k := range Profiles {
			names = append(names, string(k))
		}
		sort.Strings(names)
		return "", fmt.Errorf("unknown profile %q (available: %s)", s, strings.Join(names, ", "))
	}
	return p, nil
}

// cnsaApproved lists algorithms that meet CNSA 2.0 parameter requirements.
var cnsaApproved = map[string]bool{
	"ML-KEM-1024": true, "ML-DSA-87": true, "LMS": true, "XMSS": true, "SecP384r1MLKEM1024": true,
	"AES-256": true, "SHA-384": true, "SHA-512": true, "SHA-3": true, "HMAC": true, "PBKDF2": true,
	"ChaCha20-Poly1305": false,
}

// cnsaBelowSymmetric are quantum-safe symmetric and hash choices that CNSA 2.0
// still excludes. Generic "AES" (size unknown) is not flagged.
var cnsaBelowSymmetric = map[string]bool{
	"AES-128": true, "AES-192": true, "SHA-224": true, "SHA-256": true, "ChaCha20-Poly1305": true,
}

// Apply sets severity, deadline, message and remediation in place.
func Apply(f *model.Finding, p Profile) {
	al := kb.Default().ByName(f.Algorithm)
	bits := kb.ClassicalBits(f.Family, f.KeySize, f.Curve)
	keyEst := f.Primitive == model.PrimitiveKEM || f.Primitive == model.PrimitiveKeyAgree ||
		(f.Primitive == model.PrimitivePKE && (f.Function == "encrypt" || f.Function == "decrypt" || f.Function == "wrap"))

	switch {
	case f.Library != nil:
		applyLibrary(f)
	case f.Status == model.StatusBroken:
		f.Severity = model.SeverityCritical
		if f.Primitive == model.PrimitiveHash && f.Function == "digest" {
			// Hashing may be non-cryptographic (checksums, cache keys).
			f.Severity = model.SeverityMedium
		}
		f.Deadline = "Already disallowed"
	case f.Status == model.StatusVulnerable:
		switch {
		case f.HasTag("disables-pq-default"):
			f.Severity = model.SeverityHigh
		case f.HasTag("classical-fallback"), f.HasTag("psk-mitigated"):
			f.Severity = model.SeverityLow
		case keyEst:
			f.Severity = model.SeverityHigh
		default:
			f.Severity = model.SeverityMedium
		}
		if bits > 0 && bits < 112 {
			f.Severity = model.SeverityCritical
			f.AddTag("below-112-bit")
		}
		f.Deadline = deadline(p, f, bits)
	case f.Status == model.StatusWeakened:
		f.Severity = model.SeverityInfo
		if p == CNSA20 {
			f.Severity = model.SeverityLow
			f.Deadline = "CNSA 2.0: replace by 2030-2033"
		}
	case f.Status == model.StatusSafe, f.Status == model.StatusHybrid:
		f.Severity = model.SeverityInfo
		if p == CNSA20 && !cnsaApproved[f.Algorithm] {
			switch {
			case f.IsPublicKey():
				f.Severity = model.SeverityLow
				f.AddTag("below-cnsa-parameters")
				f.Deadline = "CNSA 2.0: use ML-KEM-1024 / ML-DSA-87"
			case cnsaBelowSymmetric[f.Algorithm]:
				f.Severity = model.SeverityLow
				f.AddTag("below-cnsa-parameters")
				f.Deadline = "CNSA 2.0: use AES-256 and SHA-384/512"
			}
		}
	default: // unknown
		f.Severity = model.SeverityLow
		if f.HasTag("keystore") {
			f.Severity = model.SeverityInfo
		}
	}
	if f.HasTag("weak-signature-hash") && f.Severity < model.SeverityHigh {
		f.Severity = model.SeverityHigh
	}

	if f.Message == "" && al != nil {
		f.Message = al.Description
	}
	if f.Remediation == "" && al != nil && f.Status != model.StatusSafe && f.Status != model.StatusHybrid {
		f.Remediation = al.Replacement
	}
	if f.Remediation == "" && f.HasTag("library-default") {
		f.Remediation = "Confirm the TLS library version (OpenSSL 3.5+ / OpenSSH 10+) or pin a hybrid group such as X25519MLKEM768 first in the list."
	}
	if f.HasTag("classical-fallback") {
		f.Message = strings.TrimSpace(f.Message + " Configured as a fallback after a post-quantum hybrid.")
	}
	if f.Certificate != nil && f.Status == model.StatusVulnerable {
		if f.Certificate.NotAfter > "2030-12-31" {
			f.AddTag("valid-beyond-2030")
			f.Message = strings.TrimSpace(f.Message + " This certificate stays valid after the 2030 deprecation date.")
		}
	}
}

func applyLibrary(f *model.Finding) {
	switch f.Library.PQC {
	case "yes", "available":
		f.Severity = model.SeverityInfo
		if f.Library.PQC == "available" {
			f.Remediation = "This version exposes ML-KEM/ML-DSA: migrate call sites in place."
		}
	case "upgrade-required":
		f.Severity = model.SeverityLow
		f.Remediation = "Upgrade to a release with ML-KEM/ML-DSA support to migrate in place."
	case "no":
		f.Severity = model.SeverityLow
		f.Remediation = "Plan to replace or wrap this library: it has no post-quantum algorithms."
	default:
		f.Severity = model.SeverityInfo
	}
}

func deadline(p Profile, f *model.Finding, bits int) string {
	if p == CNSA20 {
		proto := ""
		if f.Protocol != nil {
			proto = f.Protocol.Name
		}
		switch proto {
		case "ssh", "ipsec", "wireguard":
			return "CNSA 2.0: quantum-resistant only by 2030 (networking equipment)"
		case "tls":
			return "CNSA 2.0: quantum-resistant only by 2033 (web and cloud services)"
		}
		if f.Primitive == model.PrimitiveSignature {
			return "CNSA 2.0: quantum-resistant only by 2030 (code signing) to 2033"
		}
		return "CNSA 2.0: quantum-resistant only by 2033"
	}
	switch {
	case bits > 0 && bits < 112:
		return "Already disallowed (NIST SP 800-131A)"
	case bits == 112:
		return "Deprecated after 2030, disallowed after 2035 (NIST IR 8547)"
	default:
		return "Disallowed after 2035 (NIST IR 8547)"
	}
}
