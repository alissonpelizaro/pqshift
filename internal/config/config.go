// Package config loads shorbreak.yaml: scan settings plus the business context
// (data sensitivity, retention, exposure) that drives risk prioritization.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// FileNames are searched in the scan root, in order.
var FileNames = []string{"shorbreak.yaml", "shorbreak.yml", ".shorbreak.yaml", ".shorbreak.yml", ".shorbreak/config.yaml"}

// Config is the shorbreak.yaml document.
type Config struct {
	Version      int      `yaml:"version"`
	Profile      string   `yaml:"profile"`
	FailOn       string   `yaml:"fail-on"`
	Exclude      []string `yaml:"exclude"`
	ExcludeTests bool     `yaml:"exclude-tests"`
	MinSeverity  string   `yaml:"min-severity"`
	Baseline     string   `yaml:"baseline"`
	Context      Context  `yaml:"context"`

	Path string `yaml:"-"`
}

// Context describes systems and data so findings can be prioritized.
type Context struct {
	YearsToCRQC    int     `yaml:"years-to-crqc"`
	MigrationYears int     `yaml:"migration-years"`
	Default        Asset   `yaml:"default"`
	Assets         []Asset `yaml:"assets"`
}

// Asset is a named group of paths or endpoints that share data properties.
type Asset struct {
	Name           string   `yaml:"name"`
	Paths          []string `yaml:"paths"`
	Endpoints      []string `yaml:"endpoints"`
	Data           []string `yaml:"data"`
	RetentionYears int      `yaml:"retention-years"`
	Exposure       string   `yaml:"exposure"`

	matchers []*regexp.Regexp
}

// Defaults for the Mosca inequality when the file does not set them.
const (
	DefaultYearsToCRQC    = 10
	DefaultMigrationYears = 5
	DefaultRetentionYears = 2
)

// Load finds and parses the config file. explicit may be empty; a missing
// file yields defaults.
func Load(root, explicit string) (*Config, error) {
	// Defaults are set before decoding so that an explicit 0 in the file
	// (retention-years: 0) is kept instead of being mistaken for "unset".
	c := &Config{Context: Context{
		YearsToCRQC:    DefaultYearsToCRQC,
		MigrationYears: DefaultMigrationYears,
		Default:        Asset{RetentionYears: DefaultRetentionYears, Exposure: "unknown"},
	}}
	p := explicit
	if p == "" {
		for _, n := range FileNames {
			cand := filepath.Join(root, n)
			if _, err := os.Stat(cand); err == nil {
				p = cand
				break
			}
		}
	}
	if p != "" {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		if err := yaml.Unmarshal(b, c); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		c.Path = p
	}
	if c.Context.Default.Exposure == "" {
		c.Context.Default.Exposure = "unknown"
	}
	if c.Context.YearsToCRQC < 1 || c.Context.MigrationYears < 0 {
		return nil, fmt.Errorf("%s: context.years-to-crqc must be at least 1 and migration-years at least 0", p)
	}
	if err := c.Context.Default.validate("context.default"); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	for i := range c.Context.Assets {
		a := &c.Context.Assets[i]
		if err := a.validate(fmt.Sprintf("context.assets[%d] (%s)", i, a.Name)); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		for _, g := range a.Paths {
			re, err := GlobRegexp(g)
			if err != nil {
				return nil, fmt.Errorf("%s: context asset %q: %w", p, a.Name, err)
			}
			a.matchers = append(a.matchers, re)
		}
	}
	return c, nil
}

// Exposures and DataLabels are the accepted values for assets.
var (
	Exposures  = []string{"internet", "partner", "internal", "offline", "unknown"}
	DataLabels = []string{"phi", "pii", "financial", "cui", "classified", "secrets", "credentials", "ip"}
)

func (a *Asset) validate(where string) error {
	if a.Exposure != "" && !slices.Contains(Exposures, a.Exposure) {
		return fmt.Errorf("%s: exposure %q must be one of %s", where, a.Exposure, strings.Join(Exposures, ", "))
	}
	for _, d := range a.Data {
		if !slices.Contains(DataLabels, strings.ToLower(d)) {
			return fmt.Errorf("%s: data label %q must be one of %s", where, d, strings.Join(DataLabels, ", "))
		}
	}
	if a.RetentionYears < 0 {
		return fmt.Errorf("%s: retention-years cannot be negative", where)
	}
	return nil
}

// MatchPath returns the first context asset covering a path or endpoint.
func (c *Context) MatchPath(path, endpoint string) (*Asset, bool) {
	for i := range c.Assets {
		a := &c.Assets[i]
		for _, re := range a.matchers {
			if path != "" && re.MatchString(path) {
				return a, true
			}
		}
		for _, e := range a.Endpoints {
			if endpoint != "" && (e == endpoint || strings.TrimSuffix(e, ":443") == strings.TrimSuffix(endpoint, ":443")) {
				return a, true
			}
		}
	}
	return &c.Default, false
}

// GlobRegexp converts a gitignore-style glob to a regexp: "**" crosses
// directories, "*" does not, and patterns without "/" match at any depth.
func GlobRegexp(g string) (*regexp.Regexp, error) {
	g = strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(g)), "./")
	anchored := strings.Contains(strings.TrimSuffix(g, "/"), "/")
	g = strings.TrimSuffix(g, "/")
	var b strings.Builder
	b.WriteString("^")
	if !anchored {
		b.WriteString("(?:.*/)?")
	}
	for i := 0; i < len(g); i++ {
		c := g[i]
		switch {
		case c == '*' && i+1 < len(g) && g[i+1] == '*':
			i++
			if i+1 < len(g) && g[i+1] == '/' {
				i++
				b.WriteString("(?:.*/)?")
			} else {
				b.WriteString(".*")
			}
		case c == '*':
			b.WriteString("[^/]*")
		case c == '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("(?:/.*)?$")
	return regexp.Compile(b.String())
}
