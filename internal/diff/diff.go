// Package diff compares two CycloneDX CBOMs to show migration progress.
package diff

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/alissonpelizaro/shorbreak/internal/kb"
	"github.com/alissonpelizaro/shorbreak/internal/model"
)

type bom struct {
	Metadata struct {
		Properties []prop `json:"properties"`
	} `json:"metadata"`
	Components []struct {
		Type             string `json:"type"`
		Name             string `json:"name"`
		Version          string `json:"version"`
		CryptoProperties *struct {
			AssetType string `json:"assetType"`
			Algorithm *struct {
				Primitive string `json:"primitive"`
				ParamSet  string `json:"parameterSetIdentifier"`
				Curve     string `json:"curve"`
			} `json:"algorithmProperties"`
		} `json:"cryptoProperties"`
		Evidence *struct {
			Occurrences []json.RawMessage `json:"occurrences"`
		} `json:"evidence"`
		Properties []prop `json:"properties"`
	} `json:"components"`
}

type prop struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Asset is a comparable CBOM entry.
type Asset struct {
	Key         string `json:"key"`
	Name        string `json:"name"`
	AssetType   string `json:"assetType"`
	Status      string `json:"quantumStatus"`
	Occurrences int    `json:"occurrences"`
}

// Report is the comparison result.
type Report struct {
	ReadinessBefore string  `json:"readinessBefore,omitempty"`
	ReadinessAfter  string  `json:"readinessAfter,omitempty"`
	Added           []Asset `json:"added"`
	Removed         []Asset `json:"removed"`
	Changed         []struct {
		Asset
		Before int `json:"before"`
	} `json:"changed"`
}

func load(path string) (map[string]Asset, string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	var doc bom
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, "", fmt.Errorf("%s: not a CycloneDX JSON document: %w", path, err)
	}
	readiness := ""
	for _, p := range doc.Metadata.Properties {
		if p.Name == "shorbreak:readinessPercent" {
			readiness = p.Value + "%"
		}
	}
	out := map[string]Asset{}
	for _, c := range doc.Components {
		a := Asset{Name: c.Name, AssetType: c.Type}
		key := c.Type + "|" + c.Name + "|" + c.Version
		if cp := c.CryptoProperties; cp != nil {
			a.AssetType = cp.AssetType
			key += "|" + cp.AssetType
			if al := cp.Algorithm; al != nil {
				key += "|" + al.Primitive + "|" + al.ParamSet + "|" + al.Curve
			}
		}
		for _, p := range c.Properties {
			if p.Name == "shorbreak:quantumStatus" {
				a.Status = p.Value
			}
		}
		if a.Status == "" {
			if m := kb.Default().Normalize(c.Name); m != nil {
				a.Status = string(m.Algorithm.Status)
			} else {
				a.Status = string(model.StatusUnknown)
			}
		}
		if c.Evidence != nil {
			a.Occurrences = len(c.Evidence.Occurrences)
		}
		if a.Occurrences == 0 {
			a.Occurrences = 1
		}
		a.Key = key
		if prev, ok := out[key]; ok {
			a.Occurrences += prev.Occurrences
		}
		out[key] = a
	}
	return out, readiness, nil
}

// Compare loads and compares two CBOM files.
func Compare(before, after string) (*Report, error) {
	a, ra, err := load(before)
	if err != nil {
		return nil, err
	}
	b, rb, err := load(after)
	if err != nil {
		return nil, err
	}
	r := &Report{ReadinessBefore: ra, ReadinessAfter: rb, Added: []Asset{}, Removed: []Asset{}}
	for k, v := range b {
		old, ok := a[k]
		switch {
		case !ok:
			r.Added = append(r.Added, v)
		case old.Occurrences != v.Occurrences:
			r.Changed = append(r.Changed, struct {
				Asset
				Before int `json:"before"`
			}{v, old.Occurrences})
		}
	}
	for k, v := range a {
		if _, ok := b[k]; !ok {
			r.Removed = append(r.Removed, v)
		}
	}
	by := func(xs []Asset) { sort.Slice(xs, func(i, j int) bool { return xs[i].Key < xs[j].Key }) }
	by(r.Added)
	by(r.Removed)
	sort.Slice(r.Changed, func(i, j int) bool { return r.Changed[i].Key < r.Changed[j].Key })
	return r, nil
}

// NewVulnerable counts added or grown quantum-vulnerable or broken assets.
func (r *Report) NewVulnerable() int {
	n := 0
	for _, a := range r.Added {
		if a.Status == string(model.StatusVulnerable) || a.Status == string(model.StatusBroken) {
			n++
		}
	}
	for _, c := range r.Changed {
		if c.Occurrences > c.Before && (c.Status == string(model.StatusVulnerable) || c.Status == string(model.StatusBroken)) {
			n++
		}
	}
	return n
}

// Text renders a human-readable diff.
func (r *Report) Text(w io.Writer) {
	if r.ReadinessBefore != "" || r.ReadinessAfter != "" {
		fmt.Fprintf(w, "Quantum readiness: %s → %s\n\n", or(r.ReadinessBefore, "?"), or(r.ReadinessAfter, "?"))
	}
	line := func(sign string, a Asset, extra string) {
		fmt.Fprintf(w, "  %s %-34s %-24s %-14s %s\n", sign, trunc(a.Name, 34), a.AssetType, a.Status, extra)
	}
	fmt.Fprintf(w, "Added (%d)\n", len(r.Added))
	for _, a := range r.Added {
		line("+", a, fmt.Sprintf("%d occurrence(s)", a.Occurrences))
	}
	fmt.Fprintf(w, "\nRemoved (%d)\n", len(r.Removed))
	for _, a := range r.Removed {
		line("-", a, fmt.Sprintf("%d occurrence(s)", a.Occurrences))
	}
	fmt.Fprintf(w, "\nChanged (%d)\n", len(r.Changed))
	for _, c := range r.Changed {
		line("~", c.Asset, fmt.Sprintf("%d → %d occurrence(s)", c.Before, c.Occurrences))
	}
}

func or(a, b string) string {
	if a == "" {
		return b
	}
	return a
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

// IsCycloneDX reports whether a file looks like a CycloneDX JSON document.
func IsCycloneDX(path string) bool {
	b, err := os.ReadFile(path)
	return err == nil && strings.Contains(string(b[:min(len(b), 4096)]), `"bomFormat"`)
}
