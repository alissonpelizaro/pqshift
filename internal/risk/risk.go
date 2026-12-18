// Package risk prioritizes findings with Mosca's inequality: data that must
// stay confidential for X years, plus Y years to migrate, is already at risk
// when X + Y exceeds Z, the years until a cryptographically relevant quantum
// computer exists.
package risk

import (
	"fmt"
	"strings"
	"time"

	"github.com/alissonpelizaro/shorbreak/internal/config"
	"github.com/alissonpelizaro/shorbreak/internal/model"
)

var sensitive = map[string]string{
	"phi": "protected health information", "pii": "personal data", "financial": "financial data",
	"cui": "controlled unclassified information", "classified": "classified data",
	"secrets": "secrets", "credentials": "credentials", "ip": "intellectual property",
}

// Assess computes RiskInfo for a finding in place.
func Assess(f *model.Finding, ctx *config.Context, now time.Time) {
	if f.IsQuantumSafe() || f.Severity == model.SeverityInfo {
		return
	}
	asset, matched := ctx.MatchPath(f.Location.Path, f.Location.Endpoint)
	r := &model.RiskInfo{ContextMatched: matched, Exposure: asset.Exposure, Data: asset.Data, RetentionYears: asset.RetentionYears}
	if r.RetentionYears == 0 {
		r.RetentionYears = ctx.Default.RetentionYears
	}
	if r.Exposure == "" {
		r.Exposure = ctx.Default.Exposure
	}

	keyEst := f.Primitive == model.PrimitiveKEM || f.Primitive == model.PrimitiveKeyAgree ||
		(f.Primitive == model.PrimitivePKE && f.Function != "sign" && f.Function != "verify")
	score := 20
	switch {
	case f.Status == model.StatusBroken:
		score = 70
		r.Factors = append(r.Factors, "already broken by classical attacks")
	case f.Library != nil:
		score = 15
	case f.Status == model.StatusVulnerable && keyEst:
		score = 50
		r.Factors = append(r.Factors, "key establishment exposed to harvest-now-decrypt-later")
	case f.Status == model.StatusVulnerable:
		score = 35
		r.Factors = append(r.Factors, "signature exposed to trust-now-forge-later")
	}

	switch r.Exposure {
	case "internet":
		score += 15
		r.Factors = append(r.Factors, "internet-facing")
	case "partner":
		score += 8
		r.Factors = append(r.Factors, "partner-facing")
	case "offline":
		score -= 5
	case "unknown":
		score += 3
	}

	bonus := 0
	for _, d := range r.Data {
		if label, ok := sensitive[strings.ToLower(d)]; ok {
			bonus += 6
			r.Factors = append(r.Factors, label)
		}
	}
	if bonus > 15 {
		bonus = 15
	}
	score += bonus

	// Mosca: X (shelf life) + Y (migration) > Z (time to CRQC).
	x := r.RetentionYears
	if f.Certificate != nil && !keyEst {
		if t, err := time.Parse(time.RFC3339, f.Certificate.NotAfter); err == nil {
			if yrs := int(t.Sub(now).Hours() / 24 / 365); yrs > x {
				x = yrs
			}
		}
		if f.Certificate.IsCA {
			score += 5
			r.Factors = append(r.Factors, "certificate authority")
		}
	}
	if f.Status == model.StatusVulnerable && x+ctx.MigrationYears > ctx.YearsToCRQC {
		r.AtRiskNow = true
		if keyEst {
			score += 15
		} else {
			score += 8
		}
		r.Factors = append(r.Factors, fmt.Sprintf("Mosca: %d + %d > %d years, at risk today", x, ctx.MigrationYears, ctx.YearsToCRQC))
	}

	switch f.Confidence {
	case "medium":
		score -= 5
	case "low":
		score -= 10
	}
	if f.HasTag("classical-fallback") || f.HasTag("psk-mitigated") {
		score -= 20
	}
	if f.HasTag("test") {
		score -= 15
	}
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	r.Score = score
	switch {
	case score >= 75:
		r.Priority = "P1"
	case score >= 55:
		r.Priority = "P2"
	case score >= 35:
		r.Priority = "P3"
	default:
		r.Priority = "P4"
	}
	r.Effort = effort(f)
	f.Risk = r
}

func effort(f *model.Finding) string {
	switch {
	case strings.HasPrefix(f.Engine, "configs/"), f.HasTag("library-default"), f.HasTag("runtime-default"):
		return "low"
	case f.Library != nil && f.Library.PQC == "available":
		return "low"
	case f.Library != nil:
		return "medium"
	case f.AssetType == model.AssetCert, f.HasTag("ca"), f.HasTag("private-key"):
		return "high"
	case f.Primitive == model.PrimitiveSignature:
		return "high"
	default:
		return "medium"
	}
}
