package report

import (
	_ "embed"
	"html/template"
	"io"
	"strings"
	"time"

	"github.com/alissonpelizaro/shorbreak/internal/model"
	"github.com/alissonpelizaro/shorbreak/internal/scan"
)

//go:embed templates/report.html.tmpl
var reportTemplate string

type htmlDot struct {
	Class string
	Title string
}

type htmlData struct {
	Res        *scan.Result
	Generated  string
	Dots       []htmlDot
	Findings   []model.Finding
	Inventory  []algoCount
	MaxCount   int
	Sev        []sevCount
	Categories []model.Category
	ByCategory []catCount
}

type catCount struct {
	ID, Title string
	Count     int
}

type sevCount struct {
	Name  string
	Count int
}

func dotClass(s model.QuantumStatus) string {
	switch s {
	case model.StatusSafe, model.StatusHybrid:
		return "safe"
	case model.StatusBroken:
		return "broken"
	case model.StatusVulnerable:
		return "vuln"
	}
	return "unknown"
}

// HTML writes a self-contained report (no external assets, works offline).
func HTML(w io.Writer, res *scan.Result) error {
	funcs := template.FuncMap{
		"lower":  strings.ToLower,
		"upper":  strings.ToUpper,
		"status": statusLabel,
		"dot":    dotClass,
		"join":   strings.Join,
		"pct": func(n, max int) int {
			if max == 0 {
				return 0
			}
			return n * 100 / max
		},
		"cat": model.CategoryByID,
	}
	t, err := template.New("report").Funcs(funcs).Parse(reportTemplate)
	if err != nil {
		return err
	}
	d := htmlData{Res: res, Generated: res.StartedAt.UTC().Format(time.RFC1123), Categories: model.Categories}
	for _, f := range res.Findings {
		if f.Library == nil && f.Status != model.StatusUnknown && f.IsPublicKey() && !f.Suppressed {
			d.Dots = append(d.Dots, htmlDot{Class: dotClass(f.Status), Title: f.Display() + " · " + f.Location.String()})
		}
	}
	d.Findings = sorted(res, model.SeverityInfo)
	d.Inventory = inventory(res)
	for _, a := range d.Inventory {
		if a.Count > d.MaxCount {
			d.MaxCount = a.Count
		}
	}
	count := map[string]int{}
	for _, f := range res.Findings {
		if !f.Suppressed {
			count[f.Category]++
		}
	}
	for _, c := range model.Categories {
		if count[c.ID] > 0 {
			d.ByCategory = append(d.ByCategory, catCount{c.ID, c.Title, count[c.ID]})
		}
	}
	for _, s := range []string{"critical", "high", "medium", "low"} {
		d.Sev = append(d.Sev, sevCount{s, res.Summary.BySeverity[s]})
	}
	return t.Execute(w, d)
}
