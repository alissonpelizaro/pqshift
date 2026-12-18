// Package scan orchestrates engines over a directory tree and post-processes
// findings: suppression, baseline, policy, risk and summary.
package scan

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/alissonpelizaro/shorbreak/internal/config"
	"github.com/alissonpelizaro/shorbreak/internal/engines/certs"
	"github.com/alissonpelizaro/shorbreak/internal/engines/configs"
	"github.com/alissonpelizaro/shorbreak/internal/engines/deps"
	"github.com/alissonpelizaro/shorbreak/internal/engines/golang"
	"github.com/alissonpelizaro/shorbreak/internal/engines/source"
	"github.com/alissonpelizaro/shorbreak/internal/model"
	"github.com/alissonpelizaro/shorbreak/internal/policy"
	"github.com/alissonpelizaro/shorbreak/internal/risk"
	"github.com/alissonpelizaro/shorbreak/internal/scanner"
	"github.com/alissonpelizaro/shorbreak/internal/version"
)

// DefaultExcludes skips dependency caches, VCS metadata and build output.
var DefaultExcludes = []string{
	".git", ".hg", ".svn", "node_modules", "vendor", ".venv", "venv", "__pycache__", "site-packages",
	".terraform", ".idea", ".vscode", ".gradle", ".mvn", "target", "dist", "build", "coverage",
	".next", ".nuxt", ".cache", "bower_components", "Pods", ".tox", ".mypy_cache", ".pytest_cache",
}

// Options controls a scan.
type Options struct {
	Root         string
	Config       *config.Config
	Profile      policy.Profile
	Excludes     []string
	ExcludeTests bool
	Baseline     string
	Engines      []string // empty = all
	Workers      int
	Now          time.Time
}

// Summary aggregates a result.
type Summary struct {
	FilesScanned    int            `json:"filesScanned"`
	Assets          int            `json:"assets"`
	Findings        int            `json:"findings"`
	BySeverity      map[string]int `json:"bySeverity"`
	ByStatus        map[string]int `json:"byStatus"`
	ByAlgorithm     map[string]int `json:"byAlgorithm"`
	ByEngine        map[string]int `json:"byEngine"`
	PublicKeyAssets int            `json:"publicKeyAssets"`
	QuantumSafe     int            `json:"quantumSafe"`
	Readiness       int            `json:"readinessPercent"`
	AtRiskNow       int            `json:"atRiskNow"`
	Baselined       int            `json:"baselined"`
	Suppressed      int            `json:"suppressed"`
}

// Result is the output of a scan.
type Result struct {
	Tool       string          `json:"tool"`
	Version    string          `json:"version"`
	Target     string          `json:"target"`
	Profile    policy.Profile  `json:"profile"`
	StartedAt  time.Time       `json:"startedAt"`
	DurationMs int64           `json:"durationMs"`
	Summary    Summary         `json:"summary"`
	Findings   []model.Finding `json:"findings"`
	Errors     []string        `json:"errors,omitempty"`
}

// Engines builds the engine set, optionally filtered by name prefix.
func Engines(filter []string) ([]scanner.Engine, error) {
	src, err := source.New()
	if err != nil {
		return nil, err
	}
	all := []scanner.Engine{golang.New(), src, certs.New(), deps.New(), configs.New()}
	if len(filter) == 0 {
		return all, nil
	}
	var out []scanner.Engine
	for _, e := range all {
		for _, f := range filter {
			if strings.HasPrefix(e.Name(), f) || (f == "source" && e.Name() == "source/go") {
				out = append(out, e)
				break
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no engine matches %v (available: source, certs, deps, configs)", filter)
	}
	return out, nil
}

var testPath = regexp.MustCompile(`(?i)(^|/)(tests?|__tests__|testdata|spec|fixtures?)(/|$)|_test\.go$|(^|/)test_[^/]*\.py$|_test\.py$|Tests?\.(java|kt|cs)$|\.(spec|test)\.[jt]sx?$`)

// Run scans opts.Root.
func Run(opts Options) (*Result, error) {
	start := time.Now()
	if opts.Now.IsZero() {
		opts.Now = start
	}
	root, err := filepath.Abs(opts.Root)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	engines, err := Engines(opts.Engines)
	if err != nil {
		return nil, err
	}
	var excl []*regexp.Regexp
	for _, g := range append(append([]string{}, DefaultExcludes...), opts.Excludes...) {
		re, err := config.GlobRegexp(g)
		if err != nil {
			return nil, fmt.Errorf("exclude %q: %w", g, err)
		}
		excl = append(excl, re)
	}

	var files []*scanner.File
	addFile := func(abs, rel string, size int64) {
		files = append(files, &scanner.File{Path: filepath.ToSlash(rel), Abs: abs, Size: size})
	}
	if !info.IsDir() {
		addFile(root, filepath.Base(root), info.Size())
		root = filepath.Dir(root)
	} else {
		err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil // unreadable entries are skipped
			}
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			if rel == "." {
				return nil
			}
			for _, re := range excl {
				if re.MatchString(rel) {
					if d.IsDir() {
						return filepath.SkipDir
					}
					return nil
				}
			}
			if d.IsDir() || !d.Type().IsRegular() {
				return nil
			}
			if opts.ExcludeTests && testPath.MatchString(rel) {
				return nil
			}
			fi, err := d.Info()
			if err != nil {
				return nil
			}
			addFile(p, rel, fi.Size())
			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	res := &Result{Tool: "shorbreak", Version: version.Version, Target: opts.Root, Profile: opts.Profile, StartedAt: start}
	var mu sync.Mutex
	workers := opts.Workers
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
	}
	jobs := make(chan *scanner.File)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for f := range jobs {
				var local []model.Finding
				emit := func(fd model.Finding) { local = append(local, fd) }
				for _, e := range engines {
					if !e.Wants(f) {
						continue
					}
					if err := e.Scan(f, emit); err != nil {
						mu.Lock()
						res.Errors = append(res.Errors, fmt.Sprintf("%s: %s: %v", e.Name(), f.Path, err))
						mu.Unlock()
					}
				}
				if len(local) > 0 {
					markSuppressed(f, local)
					mu.Lock()
					res.Findings = append(res.Findings, local...)
					mu.Unlock()
				}
			}
		}()
	}
	for _, f := range files {
		jobs <- f
	}
	close(jobs)
	wg.Wait()
	res.Summary.FilesScanned = len(files)

	baseline, err := LoadBaseline(opts.Baseline)
	if err != nil {
		return nil, err
	}
	ctx := &config.Context{YearsToCRQC: config.DefaultYearsToCRQC, MigrationYears: config.DefaultMigrationYears,
		Default: config.Asset{RetentionYears: config.DefaultRetentionYears, Exposure: "unknown"}}
	if opts.Config != nil {
		ctx = &opts.Config.Context
	}
	Finalize(res, opts.Profile, ctx, baseline, opts.Now)
	res.DurationMs = time.Since(start).Milliseconds()
	return res, nil
}

// Finalize sorts, fingerprints, applies policy and risk, and summarizes.
// It is shared by directory scans and endpoint probes.
func Finalize(res *Result, profile policy.Profile, ctx *config.Context, baseline map[string]bool, now time.Time) {
	sort.SliceStable(res.Findings, func(i, j int) bool {
		a, b := res.Findings[i].Location, res.Findings[j].Location
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Endpoint != b.Endpoint {
			return a.Endpoint < b.Endpoint
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return res.Findings[i].Algorithm < res.Findings[j].Algorithm
	})
	res.Findings = dedupe(res.Findings)
	occ := map[string]int{}
	for i := range res.Findings {
		f := &res.Findings[i]
		key := f.RuleID + "|" + f.Location.Path + f.Location.Endpoint + "|" + f.Location.Snippet + "|" + f.Algorithm
		f.ID = model.Fingerprint(f.RuleID, f.Location.Path+f.Location.Endpoint, f.Location.Snippet, f.Algorithm, occ[key])
		occ[key]++
		if f.Location.Path != "" && testPath.MatchString(f.Location.Path) {
			f.AddTag("test")
		}
		policy.Apply(f, profile)
		if f.HasTag("test") && f.Severity > model.SeverityLow {
			f.Severity = model.SeverityLow
		}
		f.Category = f.Classify()
		risk.Assess(f, ctx, now)
		if baseline[f.ID] {
			f.Baselined = true
		}
	}
	s := &res.Summary
	s.BySeverity, s.ByStatus, s.ByAlgorithm, s.ByEngine = map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}
	for _, f := range res.Findings {
		s.Assets++
		s.ByStatus[string(f.Status)]++
		s.ByEngine[f.Engine]++
		if f.Library == nil {
			s.ByAlgorithm[f.Algorithm]++
		}
		if f.Library == nil && f.Status != model.StatusUnknown && f.IsPublicKey() {
			s.PublicKeyAssets++
			if f.IsQuantumSafe() {
				s.QuantumSafe++
			}
		}
		switch {
		case f.Suppressed:
			s.Suppressed++
			continue
		case f.Baselined:
			s.Baselined++
			continue
		}
		if f.Severity > model.SeverityInfo {
			s.Findings++
			s.BySeverity[f.Severity.String()]++
		}
		if f.Risk != nil && f.Risk.AtRiskNow {
			s.AtRiskNow++
		}
	}
	if s.PublicKeyAssets > 0 {
		s.Readiness = s.QuantumSafe * 100 / s.PublicKeyAssets
	}
}

var reIgnore = regexp.MustCompile(`shorbreak[:-]ignore`)

// markSuppressed honors "shorbreak:ignore" on the finding line or the line above.
func markSuppressed(f *scanner.File, fs []model.Finding) {
	lines := f.Lines()
	for i := range fs {
		ln := fs[i].Location.Line
		for _, l := range []int{ln, ln - 1} {
			if l >= 1 && l <= len(lines) && reIgnore.MatchString(lines[l-1]) {
				fs[i].Suppressed = true
			}
		}
	}
}

// Baseline is the on-disk set of accepted finding fingerprints.
type Baseline struct {
	Version      int       `json:"version"`
	Tool         string    `json:"tool"`
	CreatedAt    time.Time `json:"createdAt"`
	Fingerprints []string  `json:"fingerprints"`
}

// LoadBaseline reads a baseline file; an empty path yields an empty set.
func LoadBaseline(p string) (map[string]bool, error) {
	set := map[string]bool{}
	if p == "" {
		return set, nil
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, fmt.Errorf("baseline: %w", err)
	}
	var bl Baseline
	if err := json.Unmarshal(b, &bl); err != nil {
		return nil, fmt.Errorf("baseline %s: %w", p, err)
	}
	for _, f := range bl.Fingerprints {
		set[f] = true
	}
	return set, nil
}

// WriteBaseline saves the fingerprints of all current findings.
func WriteBaseline(p string, res *Result) (int, error) {
	bl := Baseline{Version: 1, Tool: "shorbreak " + version.Version, CreatedAt: time.Now().UTC()}
	for _, f := range res.Findings {
		if f.Severity > model.SeverityInfo && !f.Suppressed {
			bl.Fingerprints = append(bl.Fingerprints, f.ID)
		}
	}
	sort.Strings(bl.Fingerprints)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return 0, err
	}
	b, _ := json.MarshalIndent(bl, "", "  ")
	return len(bl.Fingerprints), os.WriteFile(p, append(b, '\n'), 0o644)
}

// Visible returns findings that count: not suppressed, not baselined and at
// or above min severity.
func (r *Result) Visible(min model.Severity) []model.Finding {
	var out []model.Finding
	for _, f := range r.Findings {
		if !f.Suppressed && !f.Baselined && f.Severity >= min {
			out = append(out, f)
		}
	}
	return out
}

// MaxSeverity returns the highest severity among visible findings.
func (r *Result) MaxSeverity() (model.Severity, bool) {
	max, any := model.SeverityInfo, false
	for _, f := range r.Visible(model.SeverityLow) {
		any = true
		if f.Severity > max {
			max = f.Severity
		}
	}
	return max, any
}

// dedupe drops findings that repeat an asset already reported on the same
// line: identical algorithm parameters (e.g. rsa-sha2-256 and rsa-sha2-512 in
// one sshd_config list), or a generic "EC" curve reference sitting next to the
// ECDSA or ECDH call that consumes it. Input must be sorted by location.
func dedupe(in []model.Finding) []model.Finding {
	type lineKey struct {
		path, endpoint string
		line           int
	}
	specificEC := map[lineKey]bool{}
	for _, f := range in {
		if f.Family == "ECDSA" || f.Family == "ECDH" {
			specificEC[lineKey{f.Location.Path, f.Location.Endpoint, f.Location.Line}] = true
		}
	}
	seen := map[string]bool{}
	out := in[:0]
	for _, f := range in {
		lk := lineKey{f.Location.Path, f.Location.Endpoint, f.Location.Line}
		if f.Algorithm == "EC" && f.Library == nil && specificEC[lk] {
			continue
		}
		k := fmt.Sprintf("%s|%s|%d|%s|%d|%s|%s|%s", lk.path, lk.endpoint, lk.line, f.Algorithm, f.KeySize, f.Curve, f.AssetType, f.Engine)
		if lk.line > 0 && seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	return out
}
