package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/alissonpelizaro/shorbreak/internal/config"
	"github.com/alissonpelizaro/shorbreak/internal/model"
	"github.com/alissonpelizaro/shorbreak/internal/policy"
	"github.com/alissonpelizaro/shorbreak/internal/report"
	"github.com/alissonpelizaro/shorbreak/internal/scan"
)

type outputFlags struct {
	formats   []string
	output    string
	outputDir string
	noColor   bool
	verbose   bool
	limit     int
	minSev    string
	failOn    string
	profile   string
}

func (o *outputFlags) register(cmd *cobra.Command, defLimit int) {
	f := cmd.Flags()
	f.StringSliceVarP(&o.formats, "format", "f", []string{"table"}, "output formats: table, json, cyclonedx (cbom), sarif, markdown, html (comma-separated)")
	f.StringVarP(&o.output, "output", "o", "", "write the (single) format to this file")
	f.StringVar(&o.outputDir, "output-dir", "", "write every non-table format to this directory")
	f.BoolVar(&o.noColor, "no-color", false, "disable colors (also honors NO_COLOR)")
	f.BoolVarP(&o.verbose, "verbose", "v", false, "show snippets, explanations and deadlines")
	f.IntVar(&o.limit, "limit", defLimit, "maximum findings in table output (0 = all)")
	f.StringVar(&o.minSev, "min-severity", "", "hide findings below: info, low, medium, high, critical (default low)")
	f.StringVar(&o.failOn, "fail-on", "", "exit 1 when a finding at or above this severity exists (default none)")
	f.StringVar(&o.profile, "profile", "", "compliance profile: nist-ir-8547 (default) or cnsa-2.0")
}

func colorEnabled(noColor bool) bool {
	if noColor || os.Getenv("NO_COLOR") != "" {
		return false
	}
	if os.Getenv("FORCE_COLOR") != "" {
		return true
	}
	fi, err := os.Stdout.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// emit renders all requested formats and applies --fail-on.
func (o *outputFlags) emit(w io.Writer, res *scan.Result, cfgFailOn string) error {
	min := model.SeverityLow
	if o.minSev != "" {
		v, err := model.ParseSeverity(o.minSev)
		if err != nil {
			return err
		}
		min = v
	}
	ro := report.Options{MinSeverity: min, Color: colorEnabled(o.noColor), Verbose: o.verbose, Limit: o.limit}
	var formats []string
	for _, f := range o.formats {
		n, err := report.Normalize(f)
		if err != nil {
			return err
		}
		formats = append(formats, n)
	}
	nonTable := 0
	for _, f := range formats {
		if f != "table" {
			nonTable++
		}
	}
	if nonTable > 1 && o.outputDir == "" {
		return fmt.Errorf("several formats need --output-dir")
	}
	for _, f := range formats {
		switch {
		case f == "table" && (o.output == "" || nonTable > 0):
			if err := report.Write(w, f, res, ro); err != nil {
				return err
			}
		case o.outputDir != "":
			p := filepath.Join(o.outputDir, report.DefaultFileName(f))
			if err := report.WriteFile(p, f, res, ro); err != nil {
				return err
			}
			fmt.Fprintf(os.Stderr, "wrote %s\n", p)
		case o.output != "":
			if err := report.WriteFile(o.output, f, res, ro); err != nil {
				return err
			}
			fmt.Fprintf(os.Stderr, "wrote %s\n", o.output)
		default:
			ro.Color = false
			if err := report.Write(w, f, res, ro); err != nil {
				return err
			}
		}
	}
	failOn := o.failOn
	if failOn == "" {
		failOn = cfgFailOn
	}
	if failOn == "" || failOn == "none" {
		return nil
	}
	threshold, err := model.ParseSeverity(failOn)
	if err != nil {
		return err
	}
	if max, any := res.MaxSeverity(); any && max >= threshold {
		fmt.Fprintf(os.Stderr, "shorbreak: findings at or above %s (fail-on)\n", failOn)
		return exitError{1}
	}
	return nil
}

type scanFlags struct {
	out          outputFlags
	configPath   string
	baseline     string
	excludes     []string
	excludeTests bool
	engines      []string
}

func (s *scanFlags) register(cmd *cobra.Command) {
	s.out.register(cmd, 40)
	f := cmd.Flags()
	f.StringVarP(&s.configPath, "config", "c", "", "path to shorbreak.yaml (default: search the scan root)")
	f.StringVar(&s.baseline, "baseline", "", "baseline file: findings listed there do not fail the build")
	f.StringSliceVarP(&s.excludes, "exclude", "e", nil, "gitignore-style globs to skip (repeatable)")
	f.BoolVar(&s.excludeTests, "exclude-tests", false, "skip test files and fixtures")
	f.StringSliceVar(&s.engines, "engines", nil, "limit engines: source, certs, deps, configs")
}

func (s *scanFlags) run(path string) (*scan.Result, *config.Config, error) {
	root := path
	if fi, err := os.Stat(path); err == nil && !fi.IsDir() {
		root = filepath.Dir(path)
	}
	cfg, err := config.Load(root, s.configPath)
	if err != nil {
		return nil, nil, err
	}
	profileName := s.out.profile
	if profileName == "" {
		profileName = cfg.Profile
	}
	profile, err := policy.ParseProfile(profileName)
	if err != nil {
		return nil, nil, err
	}
	baseline := s.baseline
	if baseline == "" && cfg.Baseline != "" {
		baseline = filepath.Join(root, cfg.Baseline)
	}
	if s.out.minSev == "" && cfg.MinSeverity != "" {
		s.out.minSev = cfg.MinSeverity
	}
	res, err := scan.Run(scan.Options{
		Root: path, Config: cfg, Profile: profile, Baseline: baseline,
		Excludes: append(append([]string{}, cfg.Exclude...), s.excludes...), ExcludeTests: s.excludeTests || cfg.ExcludeTests,
		Engines: s.engines,
	})
	return res, cfg, err
}

func scanCmd() *cobra.Command {
	var s scanFlags
	cmd := &cobra.Command{
		Use:   "scan [path]",
		Short: "Inventory cryptography in a directory or file",
		Example: `  shorbreak scan .
  shorbreak scan ./service --format sarif -o shorbreak.sarif
  shorbreak scan . --format table,cyclonedx,html --output-dir reports
  shorbreak scan . --profile cnsa-2.0 --fail-on high --baseline .shorbreak/baseline.json`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := "."
			if len(args) == 1 {
				path = args[0]
			}
			res, cfg, err := s.run(path)
			if err != nil {
				return err
			}
			for _, e := range res.Errors {
				fmt.Fprintln(os.Stderr, "warning:", e)
			}
			return s.out.emit(cmd.OutOrStdout(), res, cfg.FailOn)
		},
	}
	s.register(cmd)
	return cmd
}

func baselineCmd() *cobra.Command {
	var s scanFlags
	var out string
	cmd := &cobra.Command{
		Use:   "baseline [path]",
		Short: "Accept current findings so CI fails only on new ones",
		Example: `  shorbreak baseline . -o .shorbreak/baseline.json
  shorbreak scan . --baseline .shorbreak/baseline.json --fail-on high`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := "."
			if len(args) == 1 {
				path = args[0]
			}
			s.baseline = ""
			res, _, err := s.run(path)
			if err != nil {
				return err
			}
			n, err := scan.WriteBaseline(out, res)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Baseline with %d findings written to %s\n", n, out)
			return nil
		},
	}
	cmd.Flags().StringVarP(&out, "output", "o", ".shorbreak/baseline.json", "baseline file to write")
	cmd.Flags().StringVarP(&s.configPath, "config", "c", "", "path to shorbreak.yaml")
	cmd.Flags().StringSliceVarP(&s.excludes, "exclude", "e", nil, "globs to skip")
	cmd.Flags().BoolVar(&s.excludeTests, "exclude-tests", false, "skip test files")
	cmd.Flags().StringVar(&s.out.profile, "profile", "", "compliance profile")
	return cmd
}
