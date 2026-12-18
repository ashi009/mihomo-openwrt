package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ashi009/mihomo-openwrt/mihomo/config/tools/rulekit"
	"github.com/spf13/cobra"
)

func newDiffCmd() *cobra.Command {
	c := &diffCmd{
		cacheDir:   defaultCacheDir(),
		maxSamples: 20,
		scope:      "baseline",
	}
	cmd := &cobra.Command{
		Use:   "diff",
		Short: "Compare routing, DNS-bypass, and DNS-policy behavior between two configs",
		Args:  cobra.NoArgs,
		RunE:  c.run,
	}
	flags := cmd.Flags()
	flags.StringVarP(&c.cfgA, "baseline", "a", "", "path to baseline mihomo YAML config A")
	_ = cmd.MarkFlagRequired("baseline")
	flags.StringVarP(&c.cfgB, "candidate", "b", "", "path to candidate mihomo YAML config B")
	_ = cmd.MarkFlagRequired("candidate")
	flags.StringVar(&c.cacheDir, "cache", c.cacheDir, "cache directory for remote rule-providers")
	flags.StringVar(&c.rulesDir, "rules-dir", "", "optional directory containing local .mrs files")
	flags.StringVar(&c.rulesDirA, "rules-dir-a", "", "optional rules directory override for baseline config A")
	flags.StringVar(&c.rulesDirB, "rules-dir-b", "", "optional rules directory override for candidate config B")
	flags.StringVar(&c.queriesPath, "queries", "", "optional file with extra domains/IPs to probe")
	flags.IntVar(&c.maxSamples, "max-samples", c.maxSamples, "max samples per change bucket")
	flags.StringVar(&c.scope, "scope", c.scope, "probe scope: baseline (A) or union (A u B)")
	flags.BoolVar(&c.offline, "offline", false, "require remote rule-providers and geodata to work without network access")
	flags.BoolVar(&c.asJSON, "json", false, "output JSON")
	return cmd
}

type diffCmd struct {
	cfgA        string
	cfgB        string
	cacheDir    string
	rulesDir    string
	rulesDirA   string
	rulesDirB   string
	queriesPath string
	maxSamples  int
	scope       string
	offline     bool
	asJSON      bool
}

func (c *diffCmd) run(cmd *cobra.Command, _ []string) error {
	if c.scope != "baseline" && c.scope != "union" {
		return fmt.Errorf("invalid --scope %q: want baseline or union", c.scope)
	}
	rulesDirA := c.rulesDirA
	if rulesDirA == "" {
		rulesDirA = c.rulesDir
	}
	rulesDirB := c.rulesDirB
	if rulesDirB == "" {
		rulesDirB = c.rulesDir
	}

	var extra []string
	if c.queriesPath != "" {
		buf, err := os.ReadFile(c.queriesPath)
		if err != nil {
			return fmt.Errorf("read queries: %w", err)
		}
		extra = strings.Split(string(buf), "\n")
	}

	snapA, err := rulekit.LoadWithOptions(rulekit.LoadOptions{
		Context:    cmd.Context(),
		ConfigPath: c.cfgA,
		CacheDir:   c.cacheDir,
		RulesDir:   rulesDirA,
		Offline:    c.offline,
	})
	if err != nil {
		return fmt.Errorf("load A: %w", err)
	}
	defer func() { _ = snapA.Close() }()

	snapB, err := rulekit.LoadWithOptions(rulekit.LoadOptions{
		Context:    cmd.Context(),
		ConfigPath: c.cfgB,
		CacheDir:   c.cacheDir,
		RulesDir:   rulesDirB,
		Offline:    c.offline,
	})
	if err != nil {
		return fmt.Errorf("load B: %w", err)
	}
	defer func() { _ = snapB.Close() }()

	report := rulekit.Diff(snapA, snapB, rulekit.DiffOptions{
		ExtraQueries: extra,
		MaxSamples:   c.maxSamples,
	})
	total, unchanged := report.TotalProbes, report.UnchangedProbes
	routeChanges, bypassChanges, dnsChanges := report.RouteChanges, report.DNSBypassChanges, report.DNSPolicyChanges
	scope := "union"
	if c.scope == "baseline" && report.BaselineDiff != nil {
		scope = "baseline"
		total, unchanged = report.BaselineDiff.TotalProbes, report.BaselineDiff.UnchangedProbes
		routeChanges, bypassChanges, dnsChanges = report.BaselineDiff.RouteChanges, report.BaselineDiff.DNSBypassChanges, report.BaselineDiff.DNSPolicyChanges
	}

	out := cmd.OutOrStdout()
	if c.asJSON {
		return writeJSON(out, struct {
			Scope            string                     `json:"scope"`
			MetricsA         rulekit.ConfigMetrics      `json:"metrics_a"`
			MetricsB         rulekit.ConfigMetrics      `json:"metrics_b"`
			TotalProbes      int                        `json:"total_probes"`
			UnchangedProbes  int                        `json:"unchanged_probes"`
			RouteChanges     []rulekit.TransitionBucket `json:"route_changes,omitempty"`
			DNSBypassChanges []rulekit.TransitionBucket `json:"dns_bypass_changes,omitempty"`
			DNSPolicyChanges []rulekit.TransitionBucket `json:"dns_policy_changes,omitempty"`
		}{
			Scope:            scope,
			MetricsA:         report.MetricsA,
			MetricsB:         report.MetricsB,
			TotalProbes:      total,
			UnchangedProbes:  unchanged,
			RouteChanges:     routeChanges,
			DNSBypassChanges: bypassChanges,
			DNSPolicyChanges: dnsChanges,
		})
	}

	_, _ = fmt.Fprintf(out, "Config A: %d rules, %d providers (domain=%d, ipcidr=%d, classical=%d)\n",
		report.MetricsA.RuleCount, report.MetricsA.ProviderCount,
		report.MetricsA.DomainProviders, report.MetricsA.IPCIDRProviders, report.MetricsA.ClassicalProviders)
	_, _ = fmt.Fprintf(out, "Config B: %d rules, %d providers (domain=%d, ipcidr=%d, classical=%d)\n",
		report.MetricsB.RuleCount, report.MetricsB.ProviderCount,
		report.MetricsB.DomainProviders, report.MetricsB.IPCIDRProviders, report.MetricsB.ClassicalProviders)

	_, _ = fmt.Fprintf(out, "Probes (%s): %d total, %d unchanged\n", scope, total, unchanged)
	printBuckets(out, "Route Changes", routeChanges)
	printBuckets(out, "DNS Bypass Changes", bypassChanges)
	printBuckets(out, "DNS Policy Changes", dnsChanges)
	return nil
}

func printBuckets(out io.Writer, title string, buckets []rulekit.TransitionBucket) {
	_, _ = fmt.Fprintf(out, "\n[%s] (%d buckets)\n", title, len(buckets))
	for _, b := range buckets {
		_, _ = fmt.Fprintf(out, "  %-32s -> %-32s : %d\n", b.From, b.To, b.Count)
		_, _ = fmt.Fprintf(out, "    samples: %s\n", strings.Join(b.Samples, ", "))
	}
}
