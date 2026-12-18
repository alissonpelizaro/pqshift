// Command shorbreak finds quantum-vulnerable cryptography and helps migrate it
// to NIST post-quantum standards.
package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/alissonpelizaro/shorbreak/internal/version"
)

// exitError carries a process exit code.
type exitError struct{ code int }

func (e exitError) Error() string { return fmt.Sprintf("exit %d", e.code) }

func main() {
	root := &cobra.Command{
		Use:   "shorbreak",
		Short: "Find quantum-vulnerable cryptography and migrate it to post-quantum standards",
		Long: `Shorbreak inventories the cryptography in source code, dependencies, certificates,
configuration files and live endpoints, flags what a quantum computer will break,
prioritizes it by risk and proposes the fix.

Everything runs locally. Nothing leaves your machine.`,
		Version:       version.Version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetVersionTemplate("shorbreak {{.Version}}\n")
	root.AddCommand(scanCmd(), probeCmd(), fixCmd(), baselineCmd(), diffCmd(), initCmd(),
		rulesCmd(), kbCmd(), categoriesCmd(), versionCmd())
	if err := root.Execute(); err != nil {
		var ee exitError
		if errors.As(err, &ee) {
			os.Exit(ee.code)
		}
		fmt.Fprintln(os.Stderr, "shorbreak:", err)
		os.Exit(2)
	}
}

func versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the version",
		Run: func(cmd *cobra.Command, _ []string) {
			fmt.Fprintf(cmd.OutOrStdout(), "shorbreak %s", version.Version)
			if version.Commit != "" {
				fmt.Fprintf(cmd.OutOrStdout(), " (%s, %s)", version.Commit, version.Date)
			}
			fmt.Fprintln(cmd.OutOrStdout())
		},
	}
}
