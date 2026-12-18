package diff

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/alissonpelizaro/shorbreak/internal/policy"
	"github.com/alissonpelizaro/shorbreak/internal/report"
	"github.com/alissonpelizaro/shorbreak/internal/scan"
)

func writeBOM(t *testing.T, nginx string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(nginx), 0o644); err != nil {
		t.Fatal(err)
	}
	p, _ := policy.ParseProfile("")
	res, err := scan.Run(scan.Options{Root: dir, Profile: p, Now: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "bom.cdx.json")
	if err := report.WriteFile(out, "cyclonedx", res, report.Options{}); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestCompareMigration(t *testing.T) {
	before := writeBOM(t, "server {\n  ssl_ecdh_curve prime256v1;\n}\n")
	after := writeBOM(t, "server {\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
	if !IsCycloneDX(before) {
		t.Fatal("IsCycloneDX(before) = false")
	}
	r, err := Compare(before, after)
	if err != nil {
		t.Fatal(err)
	}
	if r.NewVulnerable() != 0 {
		t.Errorf("migration introduced %d vulnerable assets", r.NewVulnerable())
	}
	if len(r.Added) == 0 || len(r.Removed) == 0 {
		t.Errorf("want hybrid added and ECDH removed, got added=%v removed=%v", r.Added, r.Removed)
	}

	back, err := Compare(after, before)
	if err != nil {
		t.Fatal(err)
	}
	if back.NewVulnerable() == 0 {
		t.Error("regression to ECDH P-256 not reported as new vulnerable asset")
	}
}
