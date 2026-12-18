// Package fix proposes tier-A remediations: configuration-level changes that
// put a post-quantum hybrid key exchange first while keeping classical
// fallbacks. Changes are shown as a unified diff and only written on request.
package fix

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/alissonpelizaro/shorbreak/internal/model"
	"github.com/alissonpelizaro/shorbreak/internal/scan"
)

type editKind int

const (
	replace editKind = iota
	insertAfter
	remove
)

type edit struct {
	line int
	kind editKind
	text string
}

// Change is the set of edits for one file.
type Change struct {
	Path          string
	Abs           string
	Reason        []string
	Preconditions []string
	edits         []edit
	lines         []string
}

// Options for Plan.
type Options struct {
	AddMissing bool // insert explicit hybrid groups where none are configured
}

// Plan derives changes from scan findings.
func Plan(root string, res *scan.Result, o Options) ([]*Change, error) {
	byPath := map[string]*Change{}
	get := func(rel string) (*Change, error) {
		if c, ok := byPath[rel]; ok {
			return c, nil
		}
		abs := filepath.Join(root, filepath.FromSlash(rel))
		b, err := os.ReadFile(abs)
		if err != nil {
			return nil, err
		}
		c := &Change{Path: rel, Abs: abs, lines: strings.Split(string(b), "\n")}
		byPath[rel] = c
		return c, nil
	}
	done := map[string]bool{}
	for _, f := range res.Findings {
		if f.Suppressed || f.IsQuantumSafe() || f.HasTag("classical-fallback") || f.Location.Path == "" {
			continue
		}
		key := f.Location.Path + ":" + strconv.Itoa(f.Location.Line) + ":" + f.RuleID
		if done[key] {
			continue
		}
		done[key] = true
		var err error
		switch f.RuleID {
		case "config.nginx.ssl-ecdh-curve":
			err = prependList(get, f, `(ssl_ecdh_curve\s+)`, "X25519MLKEM768:", "nginx built with OpenSSL 3.5+ (check `nginx -V`); older OpenSSL rejects the unknown group and nginx will not start")
		case "config.apache.groups":
			err = prependList(get, f, `(SSLOpenSSLConfCmd\s+(?:Curves|Groups)\s+)`, "X25519MLKEM768:", "Apache httpd linked against OpenSSL 3.5+")
		case "config.haproxy.curves", "config.haproxy.bind-curves":
			err = prependList(get, f, `((?:ssl-default-(?:bind|server)-curves|curves)\s+)`, "X25519MLKEM768:", "HAProxy built with OpenSSL 3.5+ or AWS-LC")
		case "config.openvpn.tls-groups":
			err = prependList(get, f, `(tls-groups\s+)`, "X25519MLKEM768:", "OpenVPN 2.6+ linked against OpenSSL 3.5+")
		case "config.openssh.kex":
			err = prependList(get, f, `(KexAlgorithms\s+)`, "mlkem768x25519-sha256,sntrup761x25519-sha512,", "OpenSSH 9.9+ for mlkem768x25519-sha256 (sntrup761x25519-sha512 needs 9.0+); unknown names make sshd refuse to start, so test with `sshd -t` first")
		case "config.nginx.default-groups":
			if o.AddMissing {
				err = insertNginx(get, f)
			}
		case "go.crypto.tls.curve-preferences":
			err = goCurvePrefs(get, f)
		case "deps.go.godebug-disables-mlkem":
			err = removeGodebug(get, f)
		}
		if err != nil {
			return nil, err
		}
	}
	var out []*Change
	for _, c := range byPath {
		if len(c.edits) > 0 {
			sort.SliceStable(c.edits, func(i, j int) bool { return c.edits[i].line < c.edits[j].line })
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func (c *Change) has(line int) bool {
	for _, e := range c.edits {
		if e.line == line {
			return true
		}
	}
	return false
}

func (c *Change) note(reason, pre string) {
	if !contains(c.Reason, reason) {
		c.Reason = append(c.Reason, reason)
	}
	if pre != "" && !contains(c.Preconditions, pre) {
		c.Preconditions = append(c.Preconditions, pre)
	}
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func prependList(get func(string) (*Change, error), f model.Finding, prefix, add, pre string) error {
	c, err := get(f.Location.Path)
	if err != nil || c.has(f.Location.Line) || f.Location.Line < 1 || f.Location.Line > len(c.lines) {
		return err
	}
	old := c.lines[f.Location.Line-1]
	re := regexp.MustCompile(`(?i)` + prefix)
	loc := re.FindStringSubmatchIndex(old)
	if loc == nil {
		return nil
	}
	insertAt := loc[3]
	rest := old[insertAt:]
	if strings.HasPrefix(rest, `"`) {
		insertAt++
	}
	newLine := old[:insertAt] + add + old[insertAt:]
	c.edits = append(c.edits, edit{line: f.Location.Line, kind: replace, text: newLine})
	c.note("Put a post-quantum hybrid group first; classical groups stay as fallback.", pre)
	return nil
}

func insertNginx(get func(string) (*Change, error), f model.Finding) error {
	c, err := get(f.Location.Path)
	if err != nil {
		return err
	}
	for i, l := range c.lines {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "ssl_certificate ") && !c.has(i+1) {
			indent := l[:len(l)-len(strings.TrimLeft(l, " \t"))]
			c.edits = append(c.edits, edit{line: i + 1, kind: insertAfter, text: indent + "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;"})
		}
	}
	c.note("Pin a hybrid key-exchange group instead of relying on OpenSSL defaults.",
		"nginx built with OpenSSL 3.5+ (check `nginx -V`); older OpenSSL rejects the unknown group and nginx will not start")
	return nil
}

func goCurvePrefs(get func(string) (*Change, error), f model.Finding) error {
	c, err := get(f.Location.Path)
	if err != nil || c.has(f.Location.Line) {
		return err
	}
	src := strings.Join(c.lines, "\n")
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, f.Location.Path, src, parser.SkipObjectResolution)
	if err != nil {
		return nil
	}
	tlsName := ""
	for _, imp := range file.Imports {
		if imp.Path.Value == `"crypto/tls"` {
			tlsName = "tls"
			if imp.Name != nil {
				tlsName = imp.Name.Name
			}
		}
	}
	if tlsName == "" {
		return nil
	}
	ast.Inspect(file, func(n ast.Node) bool {
		kv, ok := n.(*ast.KeyValueExpr)
		if !ok {
			return true
		}
		if k, ok := kv.Key.(*ast.Ident); !ok || k.Name != "CurvePreferences" {
			return true
		}
		list, ok := kv.Value.(*ast.CompositeLit)
		if !ok || len(list.Elts) == 0 {
			return true
		}
		line := fset.Position(list.Elts[0].Pos()).Line
		if line != f.Location.Line && fset.Position(kv.Pos()).Line != f.Location.Line {
			return true
		}
		old := c.lines[line-1]
		col := fset.Position(list.Elts[0].Pos()).Column - 1
		if c.has(line) || col > len(old) {
			return true
		}
		newLine := old[:col] + tlsName + ".X25519MLKEM768, " + old[col:]
		c.edits = append(c.edits, edit{line: line, kind: replace, text: newLine})
		c.note("Restore Go's hybrid X25519MLKEM768 key exchange ahead of the classical curves.", "Go 1.24+ toolchain (go directive in go.mod)")
		return true
	})
	return nil
}

func removeGodebug(get func(string) (*Change, error), f model.Finding) error {
	c, err := get(f.Location.Path)
	if err != nil || c.has(f.Location.Line) || f.Location.Line < 1 {
		return err
	}
	l := strings.TrimSpace(c.lines[f.Location.Line-1])
	if strings.HasPrefix(l, "godebug (") {
		return nil
	}
	c.edits = append(c.edits, edit{line: f.Location.Line, kind: remove})
	c.note("Remove the GODEBUG override that disables post-quantum TLS key exchange.", "")
	return nil
}

// Apply writes the change to disk.
func (c *Change) Apply() error {
	info, err := os.Stat(c.Abs)
	if err != nil {
		return err
	}
	return os.WriteFile(c.Abs, []byte(strings.Join(c.newLines(), "\n")), info.Mode().Perm())
}

func (c *Change) newLines() []string {
	idx := map[int][]edit{}
	for _, e := range c.edits {
		idx[e.line] = append(idx[e.line], e)
	}
	var out []string
	for i, l := range c.lines {
		keep, line := true, l
		var after []string
		for _, e := range idx[i+1] {
			switch e.kind {
			case replace:
				line = e.text
			case remove:
				keep = false
			case insertAfter:
				after = append(after, e.text)
			}
		}
		if keep {
			out = append(out, line)
		}
		out = append(out, after...)
	}
	return out
}

// Diff writes a unified diff of the change.
func (c *Change) Diff(w io.Writer) {
	fmt.Fprintf(w, "--- a/%s\n+++ b/%s\n", c.Path, c.Path)
	const ctx = 3
	n := len(c.lines)
	type group struct{ from, to int }
	var groups []group
	for _, e := range c.edits {
		from, to := e.line-ctx, e.line+ctx
		if from < 1 {
			from = 1
		}
		if to > n {
			to = n
		}
		if len(groups) > 0 && from <= groups[len(groups)-1].to+1 {
			groups[len(groups)-1].to = to
		} else {
			groups = append(groups, group{from, to})
		}
	}
	idx := map[int][]edit{}
	for _, e := range c.edits {
		idx[e.line] = append(idx[e.line], e)
	}
	delta := 0
	for _, g := range groups {
		var body []string
		oldCount, newCount := 0, 0
		for i := g.from; i <= g.to; i++ {
			old := c.lines[i-1]
			es := idx[i]
			changed := false
			var after []string
			for _, e := range es {
				switch e.kind {
				case replace:
					body = append(body, "-"+old, "+"+e.text)
					oldCount++
					newCount++
					changed = true
				case remove:
					body = append(body, "-"+old)
					oldCount++
					changed = true
				case insertAfter:
					after = append(after, "+"+e.text)
				}
			}
			if !changed {
				body = append(body, " "+old)
				oldCount++
				newCount++
			}
			body = append(body, after...)
			newCount += len(after)
		}
		fmt.Fprintf(w, "@@ -%d,%d +%d,%d @@\n", g.from, oldCount, g.from+delta, newCount)
		for _, b := range body {
			fmt.Fprintln(w, b)
		}
		delta += newCount - oldCount
	}
}
