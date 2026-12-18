package source

import (
	"strings"
	"testing"
)

func TestStripCLike(t *testing.T) {
	src := "a := \"// not a comment\" // RSA here\n/* ECDSA\n block */ b := 1\n"
	got := string(stripComments([]byte(src), syntaxCLike))
	if strings.Contains(got, "RSA") || strings.Contains(got, "ECDSA") {
		t.Errorf("comments survived:\n%s", got)
	}
	if !strings.Contains(got, `"// not a comment"`) {
		t.Errorf("string literal was altered:\n%s", got)
	}
	if strings.Count(got, "\n") != strings.Count(src, "\n") || len(got) != len(src) {
		t.Error("line structure or offsets changed")
	}
	if !strings.Contains(got, "b := 1") {
		t.Error("code after a block comment was lost")
	}
}

func TestStripPython(t *testing.T) {
	src := "\"\"\"Docstring mentions RSA.\"\"\"\nx = 'a # b'  # DSA comment\nrsa.generate_private_key()\n"
	got := string(stripComments([]byte(src), syntaxPython))
	if strings.Contains(got, "DSA comment") || strings.Contains(got, "mentions RSA") {
		t.Errorf("comment or docstring survived:\n%s", got)
	}
	if !strings.Contains(got, "'a # b'") || !strings.Contains(got, "rsa.generate_private_key()") {
		t.Errorf("code or string altered:\n%s", got)
	}
}

func TestStripHash(t *testing.T) {
	got := string(stripComments([]byte("key: rsa # legacy ecdsa\n"), syntaxHash))
	if strings.Contains(got, "ecdsa") || !strings.Contains(got, "key: rsa") {
		t.Errorf("unexpected result %q", got)
	}
}

func TestRulesLoad(t *testing.T) {
	rules, err := LoadRules()
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, r := range rules {
		if ids[r.ID] {
			t.Errorf("duplicate rule id %s", r.ID)
		}
		ids[r.ID] = true
	}
	if len(rules) < 40 {
		t.Errorf("only %d rules loaded", len(rules))
	}
}
