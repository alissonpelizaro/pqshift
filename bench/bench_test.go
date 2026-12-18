// Package bench measures detection quality against a labelled corpus.
//
// Ground truth comes from trailing `expect: Alg[, Alg]` comments in
// testdata/corpus and from expected.yaml. A finding is a true positive when it
// sits on an expected (path, line) and its algorithm or library name equals an
// expected label. Run with BENCH_UPDATE=1 to rewrite results.json.
package bench

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/alissonpelizaro/shorbreak/internal/model"
	"github.com/alissonpelizaro/shorbreak/internal/policy"
	"github.com/alissonpelizaro/shorbreak/internal/scan"
)

const corpus = "testdata/corpus"

// Minimum quality gates; raise them as the engines improve.
const (
	minPrecision = 0.95
	minRecall    = 0.90
)

var expectRe = regexp.MustCompile(`expect:\s*(.+)$`)

type key struct {
	path string
	line int
}

type Score struct {
	TP        int     `json:"truePositives"`
	FP        int     `json:"falsePositives"`
	FN        int     `json:"falseNegatives"`
	Precision float64 `json:"precision"`
	Recall    float64 `json:"recall"`
	F1        float64 `json:"f1"`
}

func (s *Score) finish() {
	if s.TP+s.FP > 0 {
		s.Precision = round(float64(s.TP) / float64(s.TP+s.FP))
	}
	if s.TP+s.FN > 0 {
		s.Recall = round(float64(s.TP) / float64(s.TP+s.FN))
	}
	if s.Precision+s.Recall > 0 {
		s.F1 = round(2 * s.Precision * s.Recall / (s.Precision + s.Recall))
	}
}

func round(f float64) float64 { return float64(int(f*1000+0.5)) / 1000 }

type Miss struct {
	Path  string `json:"path"`
	Line  int    `json:"line"`
	Label string `json:"label"`
}

type Results struct {
	Generated      string            `json:"generated"`
	Files          int               `json:"files"`
	Labels         int               `json:"labels"`
	Overall        Score             `json:"overall"`
	ByArea         map[string]*Score `json:"byArea"`
	FalseNegatives []Miss            `json:"falseNegatives"`
	FalsePositives []Miss            `json:"falsePositives"`
}

func loadExpectations(t *testing.T) map[key][]string {
	t.Helper()
	exp := map[key][]string{}
	err := filepath.WalkDir(corpus, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(corpus, p)
		rel = filepath.ToSlash(rel)
		fh, err := os.Open(p)
		if err != nil {
			return err
		}
		defer fh.Close()
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for n := 1; sc.Scan(); n++ {
			m := expectRe.FindStringSubmatch(sc.Text())
			if m == nil {
				continue
			}
			raw := strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(strings.TrimSpace(m[1]), "-->"), "*/"))
			for _, l := range strings.Split(raw, ",") {
				if l = strings.TrimSpace(l); l != "" {
					exp[key{rel, n}] = append(exp[key{rel, n}], l)
				}
			}
		}
		return sc.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("expected.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Files map[string]map[int][]string `yaml:"files"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for path, lines := range doc.Files {
		if _, err := os.Stat(filepath.Join(corpus, path)); err != nil {
			t.Fatalf("expected.yaml names a missing file: %s", path)
		}
		for line, labels := range lines {
			exp[key{path, line}] = append(exp[key{path, line}], labels...)
		}
	}
	return exp
}

func labelOf(f model.Finding) []string {
	out := []string{f.Algorithm}
	if f.Library != nil {
		out = append(out, f.Library.Name)
	}
	return out
}

func area(path string) string {
	if i := strings.IndexByte(path, '/'); i > 0 {
		return path[:i]
	}
	return path
}

func TestCorpus(t *testing.T) {
	exp := loadExpectations(t)
	profile, _ := policy.ParseProfile("nist-ir-8547")
	res, err := scan.Run(scan.Options{Root: corpus, Profile: profile, Now: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}

	got := map[key][]model.Finding{}
	for _, f := range res.Findings {
		got[key{f.Location.Path, f.Location.Line}] = append(got[key{f.Location.Path, f.Location.Line}], f)
	}

	out := Results{Generated: time.Now().UTC().Format("2006-01-02"), Files: res.Summary.FilesScanned, ByArea: map[string]*Score{}}
	score := func(path string) *Score {
		a := area(path)
		if out.ByArea[a] == nil {
			out.ByArea[a] = &Score{}
		}
		return out.ByArea[a]
	}

	keys := map[key]bool{}
	for k := range exp {
		keys[k] = true
	}
	for k := range got {
		keys[k] = true
	}
	for k := range keys {
		findings := append([]model.Finding(nil), got[k]...)
		used := make([]bool, len(findings))
		for _, label := range exp[k] {
			out.Labels++
			hit := false
			for i, f := range findings {
				if used[i] {
					continue
				}
				for _, l := range labelOf(f) {
					if strings.EqualFold(l, label) {
						used[i], hit = true, true
						break
					}
				}
				if hit {
					break
				}
			}
			if hit {
				score(k.path).TP++
			} else {
				score(k.path).FN++
				out.FalseNegatives = append(out.FalseNegatives, Miss{k.path, k.line, label})
			}
		}
		for i, f := range findings {
			if !used[i] {
				score(k.path).FP++
				out.FalsePositives = append(out.FalsePositives, Miss{k.path, k.line, f.Algorithm})
			}
		}
	}

	for _, s := range out.ByArea {
		out.Overall.TP += s.TP
		out.Overall.FP += s.FP
		out.Overall.FN += s.FN
		s.finish()
	}
	out.Overall.finish()
	for _, list := range [][]Miss{out.FalseNegatives, out.FalsePositives} {
		sort.Slice(list, func(i, j int) bool {
			if list[i].Path != list[j].Path {
				return list[i].Path < list[j].Path
			}
			return list[i].Line < list[j].Line
		})
	}

	areas := make([]string, 0, len(out.ByArea))
	for a := range out.ByArea {
		areas = append(areas, a)
	}
	sort.Strings(areas)
	var b strings.Builder
	fmt.Fprintf(&b, "\n%-10s %4s %4s %4s %9s %7s\n", "area", "TP", "FP", "FN", "precision", "recall")
	for _, a := range areas {
		s := out.ByArea[a]
		fmt.Fprintf(&b, "%-10s %4d %4d %4d %9.3f %7.3f\n", a, s.TP, s.FP, s.FN, s.Precision, s.Recall)
	}
	o := out.Overall
	fmt.Fprintf(&b, "%-10s %4d %4d %4d %9.3f %7.3f\n", "overall", o.TP, o.FP, o.FN, o.Precision, o.Recall)
	for _, m := range out.FalseNegatives {
		fmt.Fprintf(&b, "  missed  %s:%d %s\n", m.Path, m.Line, m.Label)
	}
	for _, m := range out.FalsePositives {
		fmt.Fprintf(&b, "  extra   %s:%d %s\n", m.Path, m.Line, m.Label)
	}
	t.Log(b.String())

	if os.Getenv("BENCH_UPDATE") == "1" {
		data, _ := json.MarshalIndent(out, "", "  ")
		if err := os.WriteFile("results.json", append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if o.Precision < minPrecision {
		t.Errorf("precision %.3f below gate %.2f", o.Precision, minPrecision)
	}
	if o.Recall < minRecall {
		t.Errorf("recall %.3f below gate %.2f", o.Recall, minRecall)
	}
}
