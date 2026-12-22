package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ashi009/mihomo-openwrt/mihomo/config/tools/rulekit"
	"github.com/spf13/cobra"
)

func newCheckCmd() *cobra.Command {
	c := &checkCmd{
		cacheDir:   defaultCacheDir(),
		maxSamples: rulekit.DefaultMaxSamples,
		strict:     true,
	}
	cmd := &cobra.Command{
		Use:   "check",
		Short: "Audit rules and verify executable intents.yaml against a mihomo config",
		Args:  cobra.NoArgs,
		RunE:  c.run,
	}
	flags := cmd.Flags()
	flags.StringVar(&c.cfgPath, "config", "", "path to mihomo YAML config")
	if err := cmd.MarkFlagRequired("config"); err != nil {
		panic(err)
	}
	flags.StringVar(&c.intentsPath, "intents", "", "optional executable intents YAML")
	flags.StringVar(&c.cacheDir, "cache", c.cacheDir, "cache directory for remote rule-providers")
	flags.StringArrayVar(&c.overrides, "override", nil, "redirect remote URL prefix to local directory (<url-prefix>=<dir>, repeatable)")
	flags.IntVar(&c.maxSamples, "max-samples", c.maxSamples, "max samples per audit finding")
	flags.BoolVar(&c.strict, "strict", c.strict, "exit non-zero if DNS-bypass barriers or non-.mrs providers are found")
	flags.BoolVar(&c.failOnShadowing, "fail-on-shadowing", false, "exit non-zero if cross-target shadowing pairs are found")
	flags.BoolVar(&c.offline, "offline", false, "require rule-providers and geodata to load without network access")
	flags.BoolVar(&c.forceRefresh, "refresh", false, "re-fetch unoverridden remote rule-providers into --cache")
	flags.BoolVar(&c.asJSON, "json", false, "output JSON")
	cmd.MarkFlagsMutuallyExclusive("offline", "refresh")
	return cmd
}

type checkCmd struct {
	cfgPath         string
	intentsPath     string
	cacheDir        string
	overrides       []string
	maxSamples      int
	strict          bool
	failOnShadowing bool
	offline         bool
	forceRefresh    bool
	asJSON          bool
}

func (c *checkCmd) run(cmd *cobra.Command, _ []string) (retErr error) {
	if c.maxSamples < 0 {
		return fmt.Errorf("--max-samples must be >= 0 (got %d)", c.maxSamples)
	}
	overrides := make([]rulekit.URLOverride, 0, len(c.overrides))
	for _, raw := range c.overrides {
		ov, err := rulekit.ParseURLOverride(raw)
		if err != nil {
			return err
		}
		overrides = append(overrides, ov)
	}

	var cases []rulekit.Assertion
	if c.intentsPath != "" {
		buf, err := os.ReadFile(c.intentsPath)
		if err != nil {
			return fmt.Errorf("read intents: %w", err)
		}
		cases, err = rulekit.ParseIntents(buf)
		if err != nil {
			return fmt.Errorf("parse intents: %w", err)
		}
	}

	snap, err := rulekit.Load(cmd.Context(), rulekit.LoadOptions{
		ConfigPath:   c.cfgPath,
		CacheDir:     c.cacheDir,
		Overrides:    overrides,
		Offline:      c.offline,
		ForceRefresh: c.forceRefresh,
	})
	if err != nil {
		return err
	}
	closed := false
	defer func() {
		if !closed {
			retErr = errors.Join(retErr, snap.Close())
		}
	}()

	report, err := snap.Check(cmd.Context(), cases, rulekit.AuditOptions{MaxSamples: c.maxSamples})
	if err != nil {
		return err
	}
	// Close explicitly before returning errQuietFail so main.go does not hide Close errors.
	closed = true
	if err := snap.Close(); err != nil {
		return err
	}

	s := report.Audit.Summary
	failed := report.Failed > 0 ||
		(c.strict && (s.DNSBypassBlocked > 0 || s.NonMRSProviders > 0)) ||
		(c.failOnShadowing && s.ShadowingPairs > 0)

	out := cmd.OutOrStdout()
	if c.asJSON {
		if err := writeJSON(out, report); err != nil {
			return err
		}
	} else {
		if err := writeText(out, report, c.intentsPath != ""); err != nil {
			return err
		}
	}
	if failed {
		return errQuietFail
	}
	return nil
}

func writeText(out io.Writer, report rulekit.CheckReport, showIntents bool) error {
	s := report.Audit.Summary
	bw := bufio.NewWriter(out)

	fmt.Fprintf(bw, "Summary: %d rules, %d providers (domain=%d, ipcidr=%d, classical=%d)\n",
		s.TotalRules, s.TotalProviders, s.DomainProviders, s.IPCIDRProviders, s.ClassicalProviders)

	fmt.Fprintf(bw, "\n[Shadowing] %d rule pairs (%d entries)\n", len(report.Audit.Shadowing), s.ShadowedEntries)
	for _, f := range report.Audit.Shadowing {
		fmt.Fprintf(bw, "  rule[%d] %s (%s) shadows rule[%d] %s (%s): %d entries\n",
			f.EarlierIndex, f.EarlierRule, f.EarlierFinal,
			f.LaterIndex, f.LaterRule, f.LaterFinal, f.Count)
		if len(f.Samples) > 0 {
			fmt.Fprintf(bw, "    samples: %s\n", strings.Join(f.Samples, ", "))
		}
	}

	if report.Audit.DNSBypass != nil {
		fmt.Fprintln(bw, "\n[DNS Bypass]")
		if report.Audit.DNSBypass.BarrierIndex < 0 {
			fmt.Fprintln(bw, "  OK: no non-domain barrier before routing end")
		} else {
			fmt.Fprintf(bw, "  Barrier: rule[%d] %s (behavior=%s)\n",
				report.Audit.DNSBypass.BarrierIndex, report.Audit.DNSBypass.BarrierRule, report.Audit.DNSBypass.BarrierBehavior)
			fmt.Fprintf(bw, "  Blocked DIRECT domain rules (%d):\n", len(report.Audit.DNSBypass.BlockedDirectRules))
			for _, r := range report.Audit.DNSBypass.BlockedDirectRules {
				fmt.Fprintf(bw, "    - %s\n", r)
			}
		}
	}

	fmt.Fprintf(bw, "\n[Non-MRS Providers] (%d)\n", len(report.Audit.NonMRS))
	for _, p := range report.Audit.NonMRS {
		fmt.Fprintf(bw, "  %-20s total=%-6d class=%-25s types=%s\n",
			p.Name, p.TotalRules, p.Classification, formatTypeCounts(p.TypeCounts))
		if len(p.UnsupportedSamples) > 0 {
			fmt.Fprintf(bw, "    unsupported samples: %s\n", strings.Join(p.UnsupportedSamples, "; "))
		}
	}

	if showIntents {
		fmt.Fprintf(bw, "\nIntents: %d total, %d passed, %d failed\n",
			report.Total, report.Passed, report.Failed)
		for _, f := range report.Failures {
			fmt.Fprintf(bw, "  FAIL %-28s (%s) %s: want %q, got %q\n",
				f.Name, f.Target, f.Field, f.Want, f.Got)
		}
	}

	return bw.Flush()
}
