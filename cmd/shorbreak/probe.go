package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/alissonpelizaro/shorbreak/internal/config"
	"github.com/alissonpelizaro/shorbreak/internal/model"
	"github.com/alissonpelizaro/shorbreak/internal/policy"
	"github.com/alissonpelizaro/shorbreak/internal/probe"
	"github.com/alissonpelizaro/shorbreak/internal/scan"
	"github.com/alissonpelizaro/shorbreak/internal/version"
)

func probeCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "probe",
		Short: "Check which key exchange live TLS and SSH endpoints negotiate",
		Long: `Probe performs handshakes only: it offers each post-quantum hybrid group in turn
and records what the server accepts, plus its certificate chain or SSH host keys.
No authentication is attempted.

Probe only systems you own or are authorized to test.`,
	}
	cmd.AddCommand(probeSub("tls", "443"), probeSub("ssh", "22"))
	return cmd
}

func probeSub(kind, port string) *cobra.Command {
	var out outputFlags
	var timeout time.Duration
	var sni, targetsFile, configPath string
	var concurrency int
	c := &cobra.Command{
		Use:   kind + " <host[:port]>...",
		Short: fmt.Sprintf("Probe %s endpoints (default port %s)", strings.ToUpper(kind), port),
		Example: fmt.Sprintf(`  shorbreak probe %s example.com
  shorbreak probe %s --targets-file hosts.txt --format cyclonedx -o endpoints.cdx.json`, kind, kind),
		RunE: func(cmd *cobra.Command, args []string) error {
			targets := append([]string{}, args...)
			if targetsFile != "" {
				f, err := os.Open(targetsFile)
				if err != nil {
					return err
				}
				sc := bufio.NewScanner(f)
				for sc.Scan() {
					if t := strings.TrimSpace(sc.Text()); t != "" && !strings.HasPrefix(t, "#") {
						targets = append(targets, t)
					}
				}
				f.Close()
			}
			if len(targets) == 0 {
				return fmt.Errorf("no targets: pass host[:port] arguments or --targets-file")
			}
			cfg, err := config.Load(".", configPath)
			if err != nil {
				return err
			}
			profileName := out.profile
			if profileName == "" {
				profileName = cfg.Profile
			}
			profile, err := policy.ParseProfile(profileName)
			if err != nil {
				return err
			}
			fmt.Fprintln(os.Stderr, "shorbreak: probing handshakes only. Probe systems you own or are authorized to test.")
			start := time.Now()
			res := &scan.Result{Tool: "shorbreak", Version: version.Version, Target: strings.Join(targets, ", "), Profile: profile, StartedAt: start}
			var mu sync.Mutex
			sem := make(chan struct{}, max(1, concurrency))
			var wg sync.WaitGroup
			for _, t := range targets {
				wg.Add(1)
				sem <- struct{}{}
				go func(t string) {
					defer wg.Done()
					defer func() { <-sem }()
					o := probe.Options{Timeout: timeout, ServerName: sni}
					var fs []model.Finding
					var err error
					if kind == "tls" {
						fs, err = probe.TLS(context.Background(), t, o)
					} else {
						fs, err = probe.SSH(context.Background(), t, o)
					}
					mu.Lock()
					defer mu.Unlock()
					if err != nil {
						res.Errors = append(res.Errors, err.Error())
						return
					}
					res.Findings = append(res.Findings, fs...)
				}(t)
			}
			wg.Wait()
			res.Summary.FilesScanned = 0
			scan.Finalize(res, profile, &cfg.Context, map[string]bool{}, time.Now())
			res.DurationMs = time.Since(start).Milliseconds()
			for _, e := range res.Errors {
				fmt.Fprintln(os.Stderr, "error:", e)
			}
			if err := out.emit(cmd.OutOrStdout(), res, cfg.FailOn); err != nil {
				return err
			}
			if len(res.Findings) == 0 && len(res.Errors) > 0 {
				return exitError{2}
			}
			return nil
		},
	}
	out.register(c, 0)
	c.Flags().DurationVar(&timeout, "timeout", 8*time.Second, "per-handshake timeout")
	c.Flags().StringVar(&sni, "sni", "", "override the TLS server name (SNI)")
	c.Flags().StringVar(&targetsFile, "targets-file", "", "file with one host[:port] per line")
	c.Flags().StringVarP(&configPath, "config", "c", "", "shorbreak.yaml with endpoint context")
	c.Flags().IntVar(&concurrency, "concurrency", 4, "endpoints probed in parallel")
	return c
}
