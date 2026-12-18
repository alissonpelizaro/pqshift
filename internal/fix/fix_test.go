package fix

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alissonpelizaro/shorbreak/internal/policy"
	"github.com/alissonpelizaro/shorbreak/internal/scan"
)

var files = map[string]string{
	"nginx.conf":  "server {\n    listen 443 ssl;\n    ssl_ecdh_curve X25519:prime256v1;\n}\n",
	"sshd_config": "Port 22\nKexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n",
	"go.mod":      "module example.com/svc\n\ngo 1.24\n\ngodebug tlsmlkem=0\n",
	"server.go": `package main

import "crypto/tls"

var cfg = &tls.Config{
	CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
}
`,
}

func run(t *testing.T, dir string) *scan.Result {
	t.Helper()
	p, _ := policy.ParseProfile("nist-ir-8547")
	res, err := scan.Run(scan.Options{Root: dir, Profile: p, Now: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestPlanApplyRescan(t *testing.T) {
	dir := t.TempDir()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	changes, err := Plan(dir, run(t, dir), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != len(files) {
		var got []string
		for _, c := range changes {
			got = append(got, c.Path)
		}
		t.Fatalf("planned changes for %v, want all of %d files", got, len(files))
	}
	for _, c := range changes {
		if len(c.Preconditions) == 0 && c.Path != "go.mod" && c.Path != "server.go" {
			t.Errorf("%s: config edits must state their preconditions", c.Path)
		}
		var diff strings.Builder
		c.Diff(&diff)
		if !strings.Contains(diff.String(), "+") {
			t.Errorf("%s: empty diff", c.Path)
		}
		if err := c.Apply(); err != nil {
			t.Fatal(err)
		}
	}

	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for name, want := range map[string]string{
		"nginx.conf":  "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
		"sshd_config": "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,ecdh-sha2-nistp256",
		"server.go":   "[]tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}",
	} {
		if !strings.Contains(read(name), want) {
			t.Errorf("%s after fix:\n%s\nwant line containing %q", name, read(name), want)
		}
	}
	if strings.Contains(read("go.mod"), "tlsmlkem") {
		t.Errorf("godebug line survived:\n%s", read("go.mod"))
	}

	after := run(t, dir)
	for _, f := range after.Findings {
		if f.HasTag("disables-pq-default") {
			t.Errorf("still disables PQ default after fix: %s:%d %s", f.Location.Path, f.Location.Line, f.Title)
		}
	}
	again, err := Plan(dir, after, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != 0 {
		t.Errorf("fix is not idempotent: second plan touches %d files", len(again))
	}
}

func TestPlanSkipsSuppressedAndSafe(t *testing.T) {
	dir := t.TempDir()
	body := "server {\n    ssl_ecdh_curve X25519MLKEM768:X25519;\n    ssl_ecdh_curve prime256v1; # shorbreak:ignore\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	changes, err := Plan(dir, run(t, dir), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 0 {
		t.Errorf("expected no changes, got %d", len(changes))
	}
}
