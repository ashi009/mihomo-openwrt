package main

import (
	"context"
	"fmt"
	"time"

	"github.com/ashi009/mihomo-openwrt/mihomo/config/tools/rulekit"
	"github.com/spf13/cobra"
)

func newBuildCmd() *cobra.Command {
	c := &buildCmd{
		cacheDir: defaultCacheDir(),
		outDir:   "dist/rules",
	}
	cmd := &cobra.Command{
		Use:   "build",
		Short: "Fetch manifest sources and compile intent-based .mrs rule-sets",
		Args:  cobra.NoArgs,
		RunE:  c.run,
	}
	flags := cmd.Flags()
	flags.StringVar(&c.manifestPath, "manifest", "", "path to rule manifest YAML")
	_ = cmd.MarkFlagRequired("manifest")
	flags.StringVar(&c.cacheDir, "cache", c.cacheDir, "cache directory for upstream sources")
	flags.StringVar(&c.outDir, "out", c.outDir, "output directory for compiled .mrs files and manifest.json")
	flags.BoolVar(&c.offline, "offline", false, "require all sources to already exist in cache")
	flags.BoolVar(&c.force, "force", false, "re-download all upstream sources")
	flags.BoolVar(&c.asJSON, "json", false, "output JSON")
	return cmd
}

type buildCmd struct {
	manifestPath string
	cacheDir     string
	outDir       string
	offline      bool
	force        bool
	asJSON       bool
}

func (c *buildCmd) run(cmd *cobra.Command, _ []string) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), 3*time.Minute)
	defer cancel()

	report, err := rulekit.Build(ctx, rulekit.BuildOptions{
		ManifestPath: c.manifestPath,
		CacheDir:     c.cacheDir,
		OutDir:       c.outDir,
		Offline:      c.offline,
		ForceFetch:   c.force,
	})
	if err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	if c.asJSON {
		return writeJSON(out, report)
	}
	_, _ = fmt.Fprintf(out, "Built %d rule-sets into %s:\n", len(report.Artifacts), c.outDir)
	for _, a := range report.Artifacts {
		dropped := ""
		if len(a.DroppedCounts) > 0 {
			dropped = " dropped=" + formatTypeCounts(a.DroppedCounts)
		}
		_, _ = fmt.Fprintf(out, "  %-16s %-7s %6d entries (%4d pruned/merged) %7d B  sha256:%s%s\n",
			a.Name, a.Behavior, a.Count, a.PrunedOrMerged, a.Bytes, a.SHA256[:12], dropped)
	}
	return nil
}
