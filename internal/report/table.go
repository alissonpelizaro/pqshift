package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/alissonpelizaro/shorbreak/internal/model"
	"github.com/alissonpelizaro/shorbreak/internal/scan"
)

type palette struct{ on bool }

func (p palette) c(code, s string) string {
	if !p.on {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func (p palette) dim(s string) string   { return p.c("2", s) }
func (p palette) bold(s string) string  { return p.c("1", s) }
func (p palette) green(s string) string { return p.c("32", s) }

func (p palette) sev(s model.Severity) string {
	label := strings.ToUpper(s.String())
	switch s {
	case model.SeverityCritical:
		return p.c("1;97;41", " "+label+" ")
	case model.SeverityHigh:
		return p.c("1;91", label)
	case model.SeverityMedium:
		return p.c("1;33", label)
	case model.SeverityLow:
		return p.c("36", label)
	}
	return p.dim(label)
}

func (p palette) status(s model.QuantumStatus) string {
	label := statusLabel(s)
	switch s {
	case model.StatusSafe, model.StatusHybrid:
		return p.c("32", label)
	case model.StatusBroken:
		return p.c("91", label)
	case model.StatusVulnerable:
		return p.c("33", label)
	}
	return p.dim(label)
}

func pad(s string, n int) string {
	w := visibleLen(s)
	if w >= n {
		return s
	}
	return s + strings.Repeat(" ", n-w)
}

func visibleLen(s string) int {
	n, esc := 0, false
	for _, r := range s {
		switch {
		case r == '\x1b':
			esc = true
		case esc && r == 'm':
			esc = false
		case !esc:
			n++
		}
	}
	return n
}

func truncLeft(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return "…" + string(r[len(r)-n+1:])
}

func truncRight(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// Table renders a human-readable terminal report.
func Table(w io.Writer, res *scan.Result, o Options) error {
	p := palette{on: o.Color}
	s := res.Summary
	scope := fmt.Sprintf("%d files", s.FilesScanned)
	if eps := endpoints(res); s.FilesScanned == 0 && eps > 0 {
		scope = fmt.Sprintf("%d endpoints", eps)
		if eps == 1 {
			scope = "1 endpoint"
		}
	}
	fmt.Fprintf(w, "\n %s %s  %s\n", p.bold("Shorbreak"), p.dim(res.Version),
		p.dim(fmt.Sprintf("· %s · %s · %d ms · profile %s", res.Target, scope, res.DurationMs, res.Profile)))

	// Readiness gauge.
	const width = 28
	filled := s.Readiness * width / 100
	bar := p.green(strings.Repeat("█", filled)) + p.dim(strings.Repeat("░", width-filled))
	fmt.Fprintf(w, "\n Quantum readiness  %s %s  %s\n", bar, p.bold(fmt.Sprintf("%3d%%", s.Readiness)),
		p.dim(fmt.Sprintf("%d of %d public-key assets are quantum-safe", s.QuantumSafe, s.PublicKeyAssets)))

	var counts []string
	for _, sev := range []model.Severity{model.SeverityCritical, model.SeverityHigh, model.SeverityMedium, model.SeverityLow} {
		counts = append(counts, fmt.Sprintf("%s %d", p.sev(sev), s.BySeverity[sev.String()]))
	}
	extra := fmt.Sprintf("%d assets inventoried", s.Assets)
	if s.AtRiskNow > 0 {
		extra += fmt.Sprintf(" · %d at risk today (Mosca)", s.AtRiskNow)
	}
	if s.Baselined+s.Suppressed > 0 {
		extra += fmt.Sprintf(" · %d baselined · %d suppressed", s.Baselined, s.Suppressed)
	}
	fmt.Fprintf(w, " Findings           %s   %s\n", strings.Join(counts, "  "), p.dim(extra))

	inv := inventory(res)
	if len(inv) > 0 {
		// Fit the line in ~100 columns: 20 for the label, the rest for items.
		const budget = 78
		var parts []string
		used := 0
		for i, a := range inv {
			width := len([]rune(fmt.Sprintf("%s ×%d", a.Name, a.Count))) + 3
			more := fmt.Sprintf("+%d more", len(inv)-i)
			if i > 0 && i < len(inv)-1 && used+width+len(more) > budget {
				parts = append(parts, p.dim(more))
				break
			}
			used += width
			name := a.Name
			switch a.Status {
			case model.StatusSafe, model.StatusHybrid:
				name = p.green(name)
			case model.StatusBroken:
				name = p.c("91", name)
			}
			parts = append(parts, fmt.Sprintf("%s ×%d", name, a.Count))
		}
		fmt.Fprintf(w, " Inventory          %s\n", strings.Join(parts, p.dim(" · ")))
	}

	fs := sorted(res, o.MinSeverity)
	if o.Limit > 0 && len(fs) > o.Limit {
		fs = fs[:o.Limit]
	}
	if len(fs) == 0 {
		fmt.Fprintf(w, "\n %s\n\n", p.green("No findings at or above "+o.MinSeverity.String()+"."))
		return nil
	}
	fmt.Fprintf(w, "\n %s  %s  %s  %s\n", pad(p.dim("SEVERITY"), 10), pad(p.dim("RISK"), 4), pad(p.dim("LOCATION"), 38), p.dim("FINDING"))
	fmt.Fprintf(w, " %s\n", p.dim(strings.Repeat("─", 96)))
	for _, f := range fs {
		risk := "  "
		if f.Risk != nil {
			risk = f.Risk.Priority
		}
		fmt.Fprintf(w, " %s  %s  %s  %s %s\n", pad(p.sev(f.Severity), 10), pad(p.dim(risk), 4),
			pad(truncLeft(f.Location.String(), 38), 38), truncRight(f.Title, 60), p.dim(f.Category))
		if o.Verbose {
			if f.Location.Snippet != "" {
				fmt.Fprintf(w, " %s  %s\n", strings.Repeat(" ", 16), p.dim("│ "+truncRight(f.Location.Snippet, 76)))
			}
			if f.Message != "" {
				fmt.Fprintf(w, " %s  %s\n", strings.Repeat(" ", 16), truncRight(f.Message, 78))
			}
			if f.Deadline != "" {
				fmt.Fprintf(w, " %s  %s\n", strings.Repeat(" ", 16), p.dim("deadline: "+f.Deadline))
			}
		}
		if f.Remediation != "" {
			fmt.Fprintf(w, " %s  %s\n", strings.Repeat(" ", 16), p.c("32", "→ ")+p.dim(truncRight(f.Remediation, 76)))
		}
	}
	if total := len(res.Visible(o.MinSeverity)); o.Limit > 0 && total > o.Limit {
		fmt.Fprintf(w, "\n %s\n", p.dim(fmt.Sprintf("… %d more findings. Use --limit 0 or --format html for the full list.", total-o.Limit)))
	}
	fmt.Fprintln(w)
	return nil
}

func endpoints(res *scan.Result) int {
	seen := map[string]bool{}
	for _, f := range res.Findings {
		if f.Location.Endpoint != "" {
			seen[f.Location.Endpoint] = true
		}
	}
	return len(seen)
}
