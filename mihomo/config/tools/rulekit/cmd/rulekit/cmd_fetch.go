package main

import (
	"context"
	"fmt"
	"time"

	"github.com/ashi009/mihomo-openwrt/mihomo/config/tools/rulekit"
	"github.com/spf13/cobra"
)

func newFetchCmd() *cobra.Command {
	c := &fetchCmd{
		cacheDir: defaultCacheDir(),
	}
	cmd := &cobra.Command{
		Use:   "fetch",
		Short: "Download http rule-providers referenced by a config into local cache",
		Args:  cobra.NoArgs,
		RunE:  c.run,
	}
	flags := cmd.Flags()
	flags.StringVar(&c.cfgPath, "config", "", "path to mihomo YAML config")
	_ = cmd.MarkFlagRequired("config")
	flags.StringVar(&c.cacheDir, "cache", c.cacheDir, "cache directory for remote rule-providers")
	flags.BoolVar(&c.force, "force", false, "re-download even if already cached")
	flags.BoolVar(&c.asJSON, "json", false, "output JSON")
	return cmd
}

type fetchCmd struct {
	cfgPath  string
	cacheDir string
	force    bool
	asJSON   bool
}

func (c *fetchCmd) run(cmd *cobra.Command, _ []string) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), 2*time.Minute)
	defer cancel()

	results, err := rulekit.Fetch(ctx, c.cfgPath, c.cacheDir, c.force, nil)
	if err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	if c.asJSON {
		return writeJSON(out, results)
	}
	_, _ = fmt.Fprintf(out, "Cache directory: %s\n", c.cacheDir)
	for _, r := range results {
		status := "downloaded"
		if r.Cached {
			status = "cached"
		}
		_, _ = fmt.Fprintf(out, "  %-20s %-10s %7d B  %s\n", r.Name, status, r.Bytes, r.Path)
	}
	return nil
}
