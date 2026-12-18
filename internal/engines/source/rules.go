// Package source detects cryptographic API usage in source code with
// declarative, community-contributed rules (see the data directory).
package source

import (
	"bytes"
	"embed"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/alissonpelizaro/shorbreak/internal/kb"
	"github.com/alissonpelizaro/shorbreak/internal/model"
	"github.com/alissonpelizaro/shorbreak/internal/scanner"
)

//go:embed data/*.yaml
var ruleFiles embed.FS

// Rule is one detection pattern.
type Rule struct {
	ID          string            `yaml:"id" json:"id"`
	Languages   []string          `yaml:"languages" json:"languages"`
	Imports     []string          `yaml:"imports" json:"imports,omitempty"`
	Pattern     string            `yaml:"pattern" json:"pattern"`
	Algorithm   string            `yaml:"algorithm" json:"algorithm,omitempty"`
	AlgoGroup   int               `yaml:"algorithmGroup" json:"-"`
	AlgoMap     map[string]string `yaml:"algorithmMap" json:"-"`
	Function    string            `yaml:"function" json:"function,omitempty"`
	FuncGroup   int               `yaml:"functionGroup" json:"-"`
	FuncMap     map[string]string `yaml:"functionMap" json:"-"`
	KeySize     int               `yaml:"keySize" json:"-"`
	KeySizeGrp  int               `yaml:"keySizeGroup" json:"-"`
	KeySizeNear string            `yaml:"keySizeNear" json:"-"`
	CurveGroup  int               `yaml:"curveGroup" json:"-"`
	CurveNear   string            `yaml:"curveNear" json:"-"`
	ListGroup   int               `yaml:"listGroup" json:"-"`
	ListSep     string            `yaml:"listSeparator" json:"-"`
	Window      int               `yaml:"window" json:"-"`
	Confidence  string            `yaml:"confidence" json:"confidence"`
	Description string            `yaml:"description" json:"description"`

	re        *regexp.Regexp
	keyNearRe *regexp.Regexp
	curveRe   *regexp.Regexp
	file      string
}

// Language maps file extensions to a language id and comment syntax.
type Language struct {
	ID     string
	Syntax syntax
}

var languages = map[string]Language{
	".py": {"python", syntaxPython}, ".pyw": {"python", syntaxPython},
	".java": {"java", syntaxCLike}, ".kt": {"kotlin", syntaxCLike}, ".kts": {"kotlin", syntaxCLike},
	".scala": {"scala", syntaxCLike}, ".groovy": {"java", syntaxCLike},
	".c": {"c", syntaxCLike}, ".h": {"c", syntaxCLike},
	".cc": {"cpp", syntaxCLike}, ".cpp": {"cpp", syntaxCLike}, ".cxx": {"cpp", syntaxCLike},
	".hpp": {"cpp", syntaxCLike}, ".hh": {"cpp", syntaxCLike}, ".hxx": {"cpp", syntaxCLike},
	".js": {"javascript", syntaxCLike}, ".mjs": {"javascript", syntaxCLike}, ".cjs": {"javascript", syntaxCLike},
	".jsx": {"javascript", syntaxCLike}, ".ts": {"typescript", syntaxCLike}, ".tsx": {"typescript", syntaxCLike},
	".mts": {"typescript", syntaxCLike}, ".cts": {"typescript", syntaxCLike},
	".cs": {"csharp", syntaxCLike},
}

// LanguageOf returns the language for a path extension.
func LanguageOf(ext string) (Language, bool) {
	l, ok := languages[strings.ToLower(ext)]
	return l, ok
}

// LoadRules parses and compiles the embedded rule set.
func LoadRules() ([]*Rule, error) {
	var all []*Rule
	err := fs.WalkDir(ruleFiles, "data", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := ruleFiles.ReadFile(p)
		if err != nil {
			return err
		}
		var doc struct {
			Rules []*Rule `yaml:"rules"`
		}
		if err := yaml.Unmarshal(b, &doc); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		for _, r := range doc.Rules {
			r.file = p
			if err := r.compile(); err != nil {
				return fmt.Errorf("%s: rule %s: %w", p, r.ID, err)
			}
			all = append(all, r)
		}
		return nil
	})
	sort.SliceStable(all, func(i, j int) bool { return all[i].ID < all[j].ID })
	return all, err
}

func (r *Rule) compile() error {
	var err error
	if r.ID == "" || r.Pattern == "" || len(r.Languages) == 0 {
		return fmt.Errorf("id, pattern and languages are required")
	}
	if r.re, err = regexp.Compile(r.Pattern); err != nil {
		return err
	}
	if r.KeySizeNear != "" {
		if r.keyNearRe, err = regexp.Compile(r.KeySizeNear); err != nil {
			return err
		}
	}
	if r.CurveNear != "" {
		if r.curveRe, err = regexp.Compile(r.CurveNear); err != nil {
			return err
		}
	}
	if r.Window == 0 {
		r.Window = 4
	}
	if r.Confidence == "" {
		r.Confidence = "high"
	}
	if r.ListSep == "" {
		r.ListSep = ":"
	}
	if r.Algorithm == "" && r.AlgoGroup == 0 && r.ListGroup == 0 {
		return fmt.Errorf("algorithm, algorithmGroup or listGroup is required")
	}
	return nil
}

func (r *Rule) appliesTo(lang string) bool {
	for _, l := range r.Languages {
		if l == lang {
			return true
		}
	}
	return false
}

// Engine runs rules over source files.
type Engine struct {
	rules []*Rule
}

// New loads the embedded rules.
func New() (*Engine, error) {
	rules, err := LoadRules()
	if err != nil {
		return nil, err
	}
	return &Engine{rules: rules}, nil
}

// Rules exposes the loaded rule set (for `shorbreak rules`).
func (e *Engine) Rules() []*Rule { return e.rules }

func (e *Engine) Name() string { return "source" }

func (e *Engine) Wants(f *scanner.File) bool {
	_, ok := LanguageOf(f.Ext())
	return ok
}

func (e *Engine) Scan(f *scanner.File, emit scanner.Emitter) error {
	lang, _ := LanguageOf(f.Ext())
	raw, err := f.Content()
	if err != nil {
		return err
	}
	code := stripComments(raw, lang.Syntax)
	lineStarts := lineIndex(code)
	seen := map[string]bool{}
	for _, r := range e.rules {
		if !r.appliesTo(lang.ID) || !importsPresent(code, r.Imports) {
			continue
		}
		for _, m := range r.re.FindAllSubmatchIndex(code, -1) {
			line := lineOf(lineStarts, m[0])
			for _, fd := range r.findings(code, m, lineStarts, line, f.Path, lang.ID) {
				key := fmt.Sprintf("%d|%s|%s", line, fd.Family, fd.Algorithm)
				if seen[key] {
					continue
				}
				seen[key] = true
				emit(fd)
			}
		}
	}
	return nil
}

func (r *Rule) findings(code []byte, m []int, starts []int, line int, path, lang string) []model.Finding {
	group := func(i int) string {
		if i <= 0 || 2*i+1 >= len(m) || m[2*i] < 0 {
			return ""
		}
		return string(code[m[2*i]:m[2*i+1]])
	}
	snippet := scanner.Snippet(lineText(code, starts, line))
	loc := model.Location{Path: path, Line: line, Snippet: snippet}

	fn := r.Function
	if r.FuncGroup > 0 {
		if v, ok := r.FuncMap[group(r.FuncGroup)]; ok {
			fn = v
		}
	}
	var names []string
	switch {
	case r.ListGroup > 0:
		for _, item := range strings.Split(group(r.ListGroup), r.ListSep) {
			if item = strings.TrimSpace(item); item != "" {
				names = append(names, item)
			}
		}
	case r.AlgoGroup > 0:
		v := group(r.AlgoGroup)
		if mapped, ok := r.AlgoMap[v]; ok {
			v = mapped
		}
		names = []string{v}
	default:
		names = []string{expand(r.Algorithm, group)}
	}

	window := windowText(code, starts, line, r.Window)
	var out []model.Finding
	hasPQ := false
	for _, n := range names {
		mt := kb.Default().Normalize(n)
		if mt == nil {
			continue
		}
		if fn != "" && (mt.Function == "" || r.Function != "" || r.FuncGroup > 0) {
			mt.Function = fn
		}
		f := scanner.New(mt, "source/"+lang, r.ID, loc)
		f.Confidence = r.Confidence
		if r.KeySize > 0 {
			f.KeySize = r.KeySize
		}
		if v := group(r.KeySizeGrp); v != "" {
			f.KeySize, _ = strconv.Atoi(v)
		} else if r.keyNearRe != nil && f.KeySize == 0 {
			if km := r.keyNearRe.FindSubmatch(window); km != nil {
				f.KeySize, _ = strconv.Atoi(string(km[1]))
			}
		}
		if c := kb.CanonicalCurve(group(r.CurveGroup)); c != "" {
			f.Curve = c
		} else if r.curveRe != nil && f.Curve == "" {
			if cm := r.curveRe.FindSubmatch(window); cm != nil {
				f.Curve = kb.CanonicalCurve(string(cm[1]))
			}
		}
		f.Title = scanner.DefaultTitle(&f)
		if f.IsQuantumSafe() {
			hasPQ = true
		}
		out = append(out, f)
	}
	if r.ListGroup > 0 && hasPQ {
		for i := range out {
			if !out[i].IsQuantumSafe() {
				out[i].AddTag("classical-fallback")
			}
		}
	}
	return out
}

var reTemplate = regexp.MustCompile(`\$\{?(\d)\}?`)

func expand(tmpl string, group func(int) string) string {
	return reTemplate.ReplaceAllStringFunc(tmpl, func(s string) string {
		n, _ := strconv.Atoi(strings.Trim(s, "${}"))
		return group(n)
	})
}

func importsPresent(code []byte, imports []string) bool {
	if len(imports) == 0 {
		return true
	}
	for _, imp := range imports {
		if bytes.Contains(code, []byte(imp)) {
			return true
		}
	}
	return false
}

func lineIndex(b []byte) []int {
	starts := []int{0}
	for i, c := range b {
		if c == '\n' {
			starts = append(starts, i+1)
		}
	}
	return starts
}

// lineOf returns the 1-based line for byte offset off.
func lineOf(starts []int, off int) int {
	return sort.Search(len(starts), func(i int) bool { return starts[i] > off })
}

func lineText(b []byte, starts []int, line int) string {
	if line < 1 || line > len(starts) {
		return ""
	}
	end := len(b)
	if line < len(starts) {
		end = starts[line] - 1
	}
	return string(b[starts[line-1]:end])
}

func windowText(b []byte, starts []int, line, n int) []byte {
	from := line - 2
	if from < 0 {
		from = 0
	}
	to := line + n
	end := len(b)
	if to < len(starts) {
		end = starts[to]
	}
	return b[starts[from]:end]
}
