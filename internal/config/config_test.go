package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGlobRegexp(t *testing.T) {
	cases := []struct {
		glob, path string
		want       bool
	}{
		{"vendor/**", "vendor/a/b.go", true},
		{"vendor/**", "src/vendor/a.go", false},
		{"**/testdata/**", "pkg/x/testdata/f.pem", true},
		{"*.pem", "certs/a.pem", true},
		{"certs/*.pem", "certs/sub/a.pem", false},
		{"node_modules", "web/node_modules", true},
		{"src/**/*.java", "src/a/b/C.java", true},
	}
	for _, c := range cases {
		re, err := GlobRegexp(c.glob)
		if err != nil {
			t.Fatal(err)
		}
		if got := re.MatchString(c.path); got != c.want {
			t.Errorf("glob %q on %q = %v, want %v (re %s)", c.glob, c.path, got, c.want, re)
		}
	}
}

func load(t *testing.T, body string) (*Config, error) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "shorbreak.yaml"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return Load(dir, "")
}

func TestExplicitZeroIsKept(t *testing.T) {
	c, err := load(t, "version: 1\ncontext:\n  default:\n    retention-years: 0\n    exposure: offline\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.Context.Default.RetentionYears != 0 || c.Context.Default.Exposure != "offline" {
		t.Errorf("default = %+v, want retention 0 offline", c.Context.Default)
	}
	if c.Context.YearsToCRQC != DefaultYearsToCRQC || c.Context.MigrationYears != DefaultMigrationYears {
		t.Errorf("unset keys lost their defaults: %+v", c.Context)
	}
}

func TestDefaultsWithoutFile(t *testing.T) {
	c, err := Load(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	if c.Context.Default.RetentionYears != DefaultRetentionYears || c.Context.Default.Exposure != "unknown" {
		t.Errorf("defaults = %+v", c.Context.Default)
	}
}

func TestValidation(t *testing.T) {
	for name, body := range map[string]string{
		"default exposure": "context:\n  default:\n    exposure: moon\n",
		"asset exposure":   "context:\n  assets:\n    - name: a\n      exposure: everywhere\n",
		"data label":       "context:\n  assets:\n    - name: a\n      data: [health]\n",
		"negative years":   "context:\n  default:\n    retention-years: -1\n",
		"zero crqc":        "context:\n  years-to-crqc: 0\n",
	} {
		if _, err := load(t, body); err == nil {
			t.Errorf("%s: accepted invalid config", name)
		} else if !strings.Contains(err.Error(), "shorbreak.yaml") {
			t.Errorf("%s: error does not name the file: %v", name, err)
		}
	}
}
