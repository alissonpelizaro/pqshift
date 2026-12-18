// Package report renders scan results: terminal table, JSON, CycloneDX CBOM,
// SARIF, Markdown and a self-contained HTML report.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/alissonpelizaro/shorbreak/internal/model"
	"github.com/alissonpelizaro/shorbreak/internal/scan"
)

// Formats lists supported output formats.
var Formats = []string{"table", "json", "cyclonedx", "sarif", "markdown", "html"}

// Aliases accepted on the command line.
var aliases = map[string]string{"cbom": "cyclonedx", "cdx": "cyclonedx", "md": "markdown", "text": "table"}

// Normalize resolves a format alias.
func Normalize(f string) (string, error) {
	f = strings.ToLower(strings.TrimSpace(f))
	if a, ok := aliases[f]; ok {
		f = a
	}
	for _, x := range Formats {
		if x == f {
			return f, nil
		}
	}
	return "", fmt.Errorf("unknown format %q (available: %s, cbom)", f, strings.Join(Formats, ", "))
}

// Options tune rendering.
type Options struct {
	MinSeverity model.Severity
	Color       bool
	Verbose     bool
	Limit       int
}

// Write renders res in format to w.
func Write(w io.Writer, format string, res *scan.Result, o Options) error {
	switch format {
	case "table":
		return Table(w, res, o)
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	case "cyclonedx":
		return CycloneDX(w, res)
	case "sarif":
		return SARIF(w, res)
	case "markdown":
		return Markdown(w, res, o)
	case "html":
		return HTML(w, res)
	}
	return fmt.Errorf("unknown format %q", format)
}

// DefaultFileName suggests a file name for a format.
func DefaultFileName(format string) string {
	switch format {
	case "cyclonedx":
		return "shorbreak.cdx.json"
	case "sarif":
		return "shorbreak.sarif"
	case "markdown":
		return "shorbreak.md"
	case "html":
		return "shorbreak-report.html"
	}
	return "shorbreak." + format
}

// WriteFile renders to a file, creating parent directories.
func WriteFile(path, format string, res *scan.Result, o Options) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return Write(f, format, res, o)
}

// sorted returns visible findings ordered by severity, risk, then location.
func sorted(res *scan.Result, min model.Severity) []model.Finding {
	fs := res.Visible(min)
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		ra, rb := 0, 0
		if a.Risk != nil {
			ra = a.Risk.Score
		}
		if b.Risk != nil {
			rb = b.Risk.Score
		}
		if ra != rb {
			return ra > rb
		}
		return a.Location.String() < b.Location.String()
	})
	return fs
}

type algoCount struct {
	Name   string
	Count  int
	Status model.QuantumStatus
}

// inventory counts assets per algorithm (excluding libraries).
func inventory(res *scan.Result) []algoCount {
	idx := map[string]*algoCount{}
	for _, f := range res.Findings {
		if f.Library != nil || f.Suppressed {
			continue
		}
		name := f.Display()
		if f.AssetType == model.AssetProtocol && f.Status == model.StatusUnknown {
			name = f.Algorithm
		}
		if idx[name] == nil {
			idx[name] = &algoCount{Name: name, Status: f.Status}
		}
		idx[name].Count++
	}
	out := make([]algoCount, 0, len(idx))
	for _, v := range idx {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func statusLabel(s model.QuantumStatus) string {
	switch s {
	case model.StatusSafe:
		return "quantum-safe"
	case model.StatusHybrid:
		return "hybrid"
	case model.StatusVulnerable:
		return "vulnerable"
	case model.StatusBroken:
		return "broken"
	case model.StatusWeakened:
		return "weakened"
	}
	return "unknown"
}
