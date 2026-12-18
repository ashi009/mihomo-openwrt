package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"github.com/ashi009/mihomo-openwrt/mihomo/config/tools/rulekit"
	"github.com/spf13/cobra"
)

func newServeCmd() *cobra.Command {
	c := &serveCmd{
		cacheDir:   defaultCacheDir(),
		addr:       "127.0.0.1:8787",
		maxSamples: 100,
	}
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Start local HTTP API + workbench UI for diff, sim, and audit",
		Args:  cobra.NoArgs,
		RunE:  c.run,
	}
	flags := cmd.Flags()
	flags.StringVarP(&c.cfgA, "baseline", "a", "", "optional baseline mihomo YAML config A")
	flags.StringVarP(&c.cfgB, "candidate", "b", "", "candidate mihomo YAML config B")
	_ = cmd.MarkFlagRequired("candidate")
	flags.StringVar(&c.cacheDir, "cache", c.cacheDir, "cache directory for remote rule-providers")
	flags.StringVar(&c.rulesDir, "rules-dir", "", "directory containing compiled .mrs files and manifest.json")
	flags.StringVar(&c.rulesDirA, "rules-dir-a", "", "optional rules directory override for baseline config A")
	flags.StringVar(&c.rulesDirB, "rules-dir-b", "", "optional rules directory override for candidate config B")
	flags.StringVar(&c.manifestPath, "manifest", "", "optional rule manifest YAML")
	flags.StringVar(&c.assertionsPath, "assertions", "", "optional intent assertions YAML")
	flags.StringVar(&c.staticDir, "static", "", "optional static web UI directory (e.g. mihomo/config/tools/rulekit/web/dist)")
	flags.StringVar(&c.addr, "addr", c.addr, "listen address")
	flags.IntVar(&c.maxSamples, "max-samples", c.maxSamples, "max samples per diff/audit bucket")
	flags.BoolVar(&c.offline, "offline", false, "require remote rule-providers to already exist in cache")
	return cmd
}

type serveCmd struct {
	cfgA           string
	cfgB           string
	cacheDir       string
	rulesDir       string
	rulesDirA      string
	rulesDirB      string
	manifestPath   string
	assertionsPath string
	staticDir      string
	addr           string
	maxSamples     int
	offline        bool
}

func (c *serveCmd) run(cmd *cobra.Command, _ []string) error {
	srv, err := rulekit.NewServer(rulekit.ServerOptions{
		ConfigA:        c.cfgA,
		ConfigB:        c.cfgB,
		CacheDir:       c.cacheDir,
		RulesDir:       c.rulesDir,
		RulesDirA:      c.rulesDirA,
		RulesDirB:      c.rulesDirB,
		ManifestPath:   c.manifestPath,
		AssertionsPath: c.assertionsPath,
		StaticDir:      c.staticDir,
		MaxSamples:     c.maxSamples,
		Offline:        c.offline,
	})
	if err != nil {
		return err
	}
	defer func() { _ = srv.Close() }()

	httpSrv := &http.Server{
		Addr:              c.addr,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Rulekit Workbench ready at http://%s\n", c.addr)

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
		return <-errCh
	}
}
