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
	flags.StringVar(&c.queriesPath, "queries", "", "optional file with extra domains/IPs to probe")
	flags.IntVar(&c.maxSamples, "max-samples", c.maxSamples, "max samples per change bucket")
	flags.BoolVar(&c.asJSON, "json", false, "output JSON")
	return cmd
}

type diffCmd struct {
	cfgA        string
	cfgB        string
	cacheDir    string
	rulesDir    string
	queriesPath string
	maxSamples  int
	asJSON      bool
}

func (c *diffCmd) run(cmd *cobra.Command, _ []string) error {
	var extra []string
	if c.queriesPath != "" {
		buf, err := os.ReadFile(c.queriesPath)
		if err != nil {
			return fmt.Errorf("read queries: %w", err)
		}
		extra = strings.Split(string(buf), "\n")
	}

	snapA, err := rulekit.LoadWithOptions(rulekit.LoadOptions{
		ConfigPath: c.cfgA,
		CacheDir:   c.cacheDir,
		RulesDir:   c.rulesDir,
	})
	if err != nil {
		return fmt.Errorf("load A: %w", err)
	}
	defer func() { _ = snapA.Close() }()

	snapB, err := rulekit.LoadWithOptions(rulekit.LoadOptions{
		ConfigPath: c.cfgB,
		CacheDir:   c.cacheDir,
		RulesDir:   c.rulesDir,
	})
	if err != nil {
		return fmt.Errorf("load B: %w", err)
	}
	defer func() { _ = snapB.Close() }()

	report := rulekit.Diff(snapA, snapB, rulekit.DiffOptions{
		ExtraQueries: extra,
		MaxSamples:   c.maxSamples,
	})
	out := cmd.OutOrStdout()
	if c.asJSON {
		return writeJSON(out, report)
	}

	_, _ = fmt.Fprintf(out, "Config A: %d rules, %d providers (domain=%d, ipcidr=%d, classical=%d)\n",
		report.MetricsA.RuleCount, report.MetricsA.ProviderCount,
		report.MetricsA.DomainProviders, report.MetricsA.IPCIDRProviders, report.MetricsA.ClassicalProviders)
	_, _ = fmt.Fprintf(out, "Config B: %d rules, %d providers (domain=%d, ipcidr=%d, classical=%d)\n",
		report.MetricsB.RuleCount, report.MetricsB.ProviderCount,
		report.MetricsB.DomainProviders, report.MetricsB.IPCIDRProviders, report.MetricsB.ClassicalProviders)
	_, _ = fmt.Fprintf(out, "Probes:   %d total, %d unchanged\n", report.TotalProbes, report.UnchangedProbes)

	printBuckets(out, "Route Changes", report.RouteChanges)
	printBuckets(out, "DNS Bypass Changes", report.DNSBypassChanges)
	printBuckets(out, "DNS Policy Changes", report.DNSPolicyChanges)
	return nil
}

func printBuckets(out io.Writer, title string, buckets []rulekit.TransitionBucket) {
	_, _ = fmt.Fprintf(out, "\n[%s] (%d buckets)\n", title, len(buckets))
	for _, b := range buckets {
		_, _ = fmt.Fprintf(out, "  %-32s -> %-32s : %d\n", b.From, b.To, b.Count)
		_, _ = fmt.Fprintf(out, "    samples: %s\n", strings.Join(b.Samples, ", "))
	}
}
