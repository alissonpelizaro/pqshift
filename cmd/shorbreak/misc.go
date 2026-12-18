package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/alissonpelizaro/shorbreak/internal/diff"
	"github.com/alissonpelizaro/shorbreak/internal/engines/source"
	"github.com/alissonpelizaro/shorbreak/internal/fix"
	"github.com/alissonpelizaro/shorbreak/internal/kb"
	"github.com/alissonpelizaro/shorbreak/internal/model"
	"github.com/alissonpelizaro/shorbreak/internal/policy"
)

func fixCmd() *cobra.Command {
	var s scanFlags
	var write, addMissing bool
	cmd := &cobra.Command{
		Use:   "fix [path]",
		Short: "Propose configuration fixes that enable hybrid post-quantum key exchange",
		Long: `fix rewrites TLS and SSH configuration so a post-quantum hybrid group comes first
and classical groups remain as fallback (nginx, Apache, HAProxy, OpenVPN, OpenSSH,
Go tls.Config, go.mod GODEBUG). It prints a unified diff; --write applies it.

Every change lists its preconditions (for example OpenSSL 3.5+). Test the new
configuration before deploying it.`,
		Example: `  shorbreak fix .            # dry run: show the diff
  shorbreak fix . --write    # apply
  shorbreak fix . --add-missing  # also pin groups where none are configured`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := "."
			if len(args) == 1 {
				path = args[0]
			}
			s.engines = []string{"source", "configs", "deps"}
			res, _, err := s.run(path)
			if err != nil {
				return err
			}
			root := path
			if fi, err := os.Stat(path); err == nil && !fi.IsDir() {
				root = filepath.Dir(path)
			}
			changes, err := fix.Plan(root, res, fix.Options{AddMissing: addMissing})
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if len(changes) == 0 {
				fmt.Fprintln(w, "No configuration-level fixes available. Code-level and certificate migrations need a plan: run `shorbreak scan -v`.")
				return nil
			}
			color := colorEnabled(false)
			for _, c := range changes {
				var buf bytes.Buffer
				for _, r := range c.Reason {
					fmt.Fprintf(&buf, "# %s: %s\n", c.Path, r)
				}
				for _, p := range c.Preconditions {
					fmt.Fprintf(&buf, "%s\n", wrapComment("requires: "+p, 96))
				}
				c.Diff(&buf)
				writeDiff(w, buf.String(), color)
				fmt.Fprintln(w)
			}
			if !write {
				fmt.Fprintf(w, "Dry run: %d file(s) would change. Re-run with --write to apply.\n", len(changes))
				return nil
			}
			for _, c := range changes {
				if err := c.Apply(); err != nil {
					return err
				}
				fmt.Fprintf(w, "updated %s\n", c.Path)
			}
			fmt.Fprintln(w, "Verify with `shorbreak scan` and, for servers, `shorbreak probe tls <host>` after reload.")
			return nil
		},
	}
	cmd.Flags().BoolVar(&write, "write", false, "apply the changes to disk")
	cmd.Flags().BoolVar(&addMissing, "add-missing", false, "insert explicit hybrid groups where the config relies on library defaults")
	cmd.Flags().StringVarP(&s.configPath, "config", "c", "", "path to shorbreak.yaml")
	cmd.Flags().StringSliceVarP(&s.excludes, "exclude", "e", nil, "globs to skip")
	return cmd
}

func diffCmd() *cobra.Command {
	var asJSON bool
	var failOnNew bool
	cmd := &cobra.Command{
		Use:   "diff <before.cdx.json> <after.cdx.json>",
		Short: "Compare two CBOMs to track migration progress",
		Example: `  shorbreak diff main.cdx.json branch.cdx.json
  shorbreak diff last-quarter.cdx.json today.cdx.json --json`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			r, err := diff.Compare(args[0], args[1])
			if err != nil {
				return err
			}
			if asJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				if err := enc.Encode(r); err != nil {
					return err
				}
			} else {
				r.Text(cmd.OutOrStdout())
			}
			if failOnNew && r.NewVulnerable() > 0 {
				fmt.Fprintf(os.Stderr, "shorbreak: %d new quantum-vulnerable asset(s)\n", r.NewVulnerable())
				return exitError{1}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "JSON output")
	cmd.Flags().BoolVar(&failOnNew, "fail-on-new", false, "exit 1 if new quantum-vulnerable assets appear")
	return cmd
}

const configTemplate = `# Shorbreak configuration: https://alissonpelizaro.github.io/shorbreak/docs/reference/configuration/
version: 1

# nist-ir-8547 (default) or cnsa-2.0
profile: nist-ir-8547

# Exit 1 when a finding at or above this severity exists: low, medium, high, critical or none.
fail-on: none

# Findings listed in the baseline never fail the build.
# baseline: .shorbreak/baseline.json

# gitignore-style globs, in addition to the built-in excludes (node_modules, vendor, .git...).
exclude:
  - "**/testdata/**"

# Business context drives risk prioritization (Mosca's inequality: X + Y > Z).
context:
  years-to-crqc: 10        # Z: years until a cryptographically relevant quantum computer
  migration-years: 5       # Y: how long your migration takes
  default:
    retention-years: 2     # X: how long data must stay confidential
    exposure: unknown      # internet, partner, internal, offline or unknown
  assets:
    - name: example-records-service
      paths: ["services/records/**"]
      endpoints: ["records.example.com:443"]
      data: [pii]          # phi, pii, financial, cui, classified, secrets, credentials, ip
      retention-years: 25
      exposure: internet
`

func initCmd() *cobra.Command {
	var force bool
	return func() *cobra.Command {
		cmd := &cobra.Command{
			Use:   "init",
			Short: "Write a starter shorbreak.yaml",
			RunE: func(cmd *cobra.Command, _ []string) error {
				const p = "shorbreak.yaml"
				if _, err := os.Stat(p); err == nil && !force {
					return fmt.Errorf("%s already exists (use --force to overwrite)", p)
				}
				if err := os.WriteFile(p, []byte(configTemplate), 0o644); err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "Wrote %s. Describe your systems under context.assets to prioritize findings.\n", p)
				return nil
			},
		}
		cmd.Flags().BoolVar(&force, "force", false, "overwrite an existing file")
		return cmd
	}()
}

func rulesCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "rules",
		Short: "List source-code detection rules",
		RunE: func(cmd *cobra.Command, _ []string) error {
			rules, err := source.LoadRules()
			if err != nil {
				return err
			}
			if asJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(rules)
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "RULE\tLANGUAGES\tDESCRIPTION")
			for _, r := range rules {
				fmt.Fprintf(tw, "%s\t%s\t%s\n", r.ID, strings.Join(r.Languages, ","), r.Description)
			}
			fmt.Fprintf(tw, "\n%d rules. Go code is analyzed with the go/ast syntax tree in addition to these rules.\n", len(rules))
			return tw.Flush()
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "JSON output")
	return cmd
}

func kbCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:       "kb [algorithms|libraries|profiles]",
		Short:     "Show the knowledge base: algorithm catalog, library support, profiles",
		Args:      cobra.MaximumNArgs(1),
		ValidArgs: []string{"algorithms", "libraries", "profiles"},
		RunE: func(cmd *cobra.Command, args []string) error {
			what := "algorithms"
			if len(args) == 1 {
				what = args[0]
			}
			b := kb.Default()
			w := cmd.OutOrStdout()
			var v any
			switch what {
			case "algorithms":
				v = b.SortedAlgorithms()
			case "libraries":
				v = map[string]any{"libraries": b.Libraries, "runtimes": b.Runtimes}
			case "profiles":
				v = policy.Profiles
			default:
				return fmt.Errorf("unknown section %q", what)
			}
			if asJSON {
				enc := json.NewEncoder(w)
				enc.SetIndent("", "  ")
				return enc.Encode(v)
			}
			tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
			switch what {
			case "algorithms":
				fmt.Fprintln(tw, "ALGORITHM\tSTATUS\tPRIMITIVE\tREPLACEMENT")
				for _, a := range b.SortedAlgorithms() {
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", a.Name, a.Status, a.Primitive, a.Replacement)
				}
			case "libraries":
				fmt.Fprintln(tw, "ECOSYSTEM\tLIBRARY\tPQC\tSINCE\tNOTE")
				for _, l := range b.Libraries {
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", l.Ecosystem, l.Name, l.PQC, l.PQCSince, l.Note)
				}
				for _, l := range b.Runtimes {
					fmt.Fprintf(tw, "runtime\t%s\t%s\t%s\t%s\n", l.Name, l.PQC, l.PQCSince, l.Note)
				}
			case "profiles":
				for k, d := range policy.Profiles {
					fmt.Fprintf(tw, "%s\t%s\n", k, d)
				}
			}
			return tw.Flush()
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "JSON output")
	return cmd
}

func categoriesCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "categories",
		Short: "List finding categories (the rule IDs used in SARIF)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if asJSON {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(model.Categories)
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tSEVERITY\tTITLE")
			for _, c := range model.Categories {
				fmt.Fprintf(tw, "%s\t%s\t%s\n", c.ID, c.Severity, c.Title)
			}
			return tw.Flush()
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "JSON output")
	return cmd
}

// wrapComment wraps text into "# "-prefixed lines of at most width columns.
func wrapComment(text string, width int) string {
	var lines []string
	line := "#"
	for _, word := range strings.Fields(text) {
		if len(line)+1+len(word) > width && line != "#" {
			lines = append(lines, line)
			line = "#  "
		}
		if strings.HasSuffix(line, " ") {
			line += word
		} else {
			line += " " + word
		}
	}
	return strings.Join(append(lines, line), "\n")
}

// writeDiff prints a unified diff, colored when the terminal allows it.
func writeDiff(w io.Writer, diff string, color bool) {
	for _, l := range strings.Split(strings.TrimSuffix(diff, "\n"), "\n") {
		code := ""
		switch {
		case !color:
		case strings.HasPrefix(l, "+++"), strings.HasPrefix(l, "---"):
			code = "1"
		case strings.HasPrefix(l, "+"):
			code = "32"
		case strings.HasPrefix(l, "-"):
			code = "91"
		case strings.HasPrefix(l, "@@"):
			code = "36"
		case strings.HasPrefix(l, "#"):
			code = "2"
		}
		if code != "" {
			l = "\x1b[" + code + "m" + l + "\x1b[0m"
		}
		fmt.Fprintln(w, l)
	}
}
