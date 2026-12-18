package main

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var bin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "shorbreak-cli")
	if err != nil {
		panic(err)
	}
	bin = filepath.Join(dir, "shorbreak")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		panic(string(out))
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func shorbreak(t *testing.T, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), "NO_COLOR=1")
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return string(out), ee.ExitCode()
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(out), 0
}

const corpus = "../../bench/testdata/corpus"

func TestExitCodes(t *testing.T) {
	if _, code := shorbreak(t, "scan", corpus, "--fail-on", "high"); code != 1 {
		t.Errorf("--fail-on high on vulnerable corpus: exit %d, want 1", code)
	}
	if _, code := shorbreak(t, "scan", corpus, "--fail-on", "none"); code != 0 {
		t.Errorf("--fail-on none: exit %d, want 0", code)
	}
	if _, code := shorbreak(t, "scan", "/definitely/not/here"); code != 2 {
		t.Errorf("missing path: exit %d, want 2", code)
	}
	if _, code := shorbreak(t, "scan", corpus, "--format", "pdf"); code != 2 {
		t.Errorf("unknown format: exit %d, want 2", code)
	}
}

func TestOutputDirWritesEveryFormat(t *testing.T) {
	dir := t.TempDir()
	if out, code := shorbreak(t, "scan", corpus, "--format", "json,cyclonedx,sarif,markdown,html", "--output-dir", dir, "--fail-on", "none"); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 5 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("wrote %v, want 5 reports", names)
	}
}

func TestBaselineSuppressesKnownFindings(t *testing.T) {
	base := filepath.Join(t.TempDir(), "baseline.json")
	if out, code := shorbreak(t, "baseline", corpus, "-o", base); code != 0 {
		t.Fatalf("baseline exit %d: %s", code, out)
	}
	if out, code := shorbreak(t, "scan", corpus, "--baseline", base, "--fail-on", "low"); code != 0 {
		t.Errorf("scan with full baseline should pass, exit %d:\n%s", code, out)
	}
}

func TestMachineReadableCatalogs(t *testing.T) {
	for _, args := range [][]string{{"rules", "--json"}, {"kb", "algorithms", "--json"}, {"categories", "--json"}} {
		out, code := shorbreak(t, args...)
		if code != 0 {
			t.Fatalf("%v: exit %d", args, code)
		}
		var v any
		if err := json.Unmarshal([]byte(out), &v); err != nil {
			t.Errorf("%v: invalid JSON: %v", args, err)
		}
	}
}

func TestVersion(t *testing.T) {
	out, code := shorbreak(t, "version")
	if code != 0 || !strings.Contains(out, "shorbreak") {
		t.Errorf("version: exit %d, %q", code, out)
	}
}
