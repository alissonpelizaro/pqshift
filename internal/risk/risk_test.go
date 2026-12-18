package risk

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/alissonpelizaro/shorbreak/internal/config"
	"github.com/alissonpelizaro/shorbreak/internal/model"
)

const cfg = `version: 1
context:
  years-to-crqc: 10
  migration-years: 5
  assets:
    - name: citizen-records
      paths: ["records/**"]
      data: [pii, phi]
      retention-years: 25
      exposure: internet
    - name: build-tools
      paths: ["tools/**"]
      retention-years: 0
      exposure: offline
`

func ctx(t *testing.T) *config.Context {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "shorbreak.yaml"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	return &c.Context
}

func kex(path string) *model.Finding {
	return &model.Finding{
		Algorithm: "ECDH", Family: "ECDH", Status: model.StatusVulnerable,
		Primitive: model.PrimitiveKeyAgree, Function: "key-agree", Severity: model.SeverityHigh,
		Location: model.Location{Path: path, Line: 1},
	}
}

func TestMoscaPrioritizesLongLivedInternetData(t *testing.T) {
	c := ctx(t)
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	hot, cold := kex("records/api/server.go"), kex("tools/gen/main.go")
	Assess(hot, c, now)
	Assess(cold, c, now)
	if hot.Risk == nil || cold.Risk == nil {
		t.Fatal("risk not assessed")
	}
	if !hot.Risk.ContextMatched || hot.Risk.RetentionYears != 25 {
		t.Errorf("records asset not matched: %+v", hot.Risk)
	}
	if !hot.Risk.AtRiskNow {
		t.Error("25y retention + 5y migration > 10y to CRQC must be at risk now (Mosca)")
	}
	if hot.Risk.Priority != "P1" {
		t.Errorf("hot priority %s (score %d), want P1", hot.Risk.Priority, hot.Risk.Score)
	}
	if cold.Risk.Score >= hot.Risk.Score {
		t.Errorf("offline tooling scored %d >= internet records %d", cold.Risk.Score, hot.Risk.Score)
	}
	if hot.Risk.Score > 100 || cold.Risk.Score < 0 {
		t.Error("score out of 0..100")
	}
}

func TestSafeFindingsAreNotScored(t *testing.T) {
	f := &model.Finding{Algorithm: "ML-KEM-768", Status: model.StatusSafe, Severity: model.SeverityInfo}
	Assess(f, ctx(t), time.Now())
	if f.Risk != nil {
		t.Errorf("quantum-safe finding got risk %+v", f.Risk)
	}
}
