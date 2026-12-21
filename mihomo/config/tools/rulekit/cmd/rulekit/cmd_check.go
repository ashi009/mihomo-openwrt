package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/ashi009/mihomo-openwrt/mihomo/config/tools/rulekit"
	"github.com/spf13/cobra"
)

func newCheckCmd() *cobra.Command {
	c := &checkCmd{
		cacheDir:   defaultCacheDir(),
		maxSamples: 20,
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
	_ = cmd.MarkFlagRequired("config")
	flags.StringVar(&c.intentsPath, "intents", "", "optional executable intents YAML")
	flags.StringVar(&c.cacheDir, "cache", c.cacheDir, "cache directory for remote rule-providers")
	flags.StringArrayVar(&c.overrides, "override", nil, "redirect remote URL prefix to local directory (<url-prefix>=<dir>, repeatable)")
	flags.IntVar(&c.maxSamples, "max-samples", c.maxSamples, "max samples per audit finding")
	flags.BoolVar(&c.strict, "strict", c.strict, "exit non-zero if DNS-bypass barriers or non-.mrs providers are found")
	flags.BoolVar(&c.failOnShadowing, "fail-on-shadowing", false, "exit non-zero if cross-target shadowing pairs are found")
	flags.BoolVar(&c.offline, "offline", false, "require rule-providers and geodata to load without network access")
	flags.BoolVar(&c.forceRefresh, "refresh", false, "re-fetch unoverridden remote rule-providers into --cache")
	flags.BoolVar(&c.asJSON, "json", false, "output JSON")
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

func (c *checkCmd) run(cmd *cobra.Command, _ []string) error {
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
	defer func() { _ = snap.Close() }()

	report, err := snap.Check(cases, rulekit.AuditOptions{MaxSamples: c.maxSamples})
	if err != nil {
		return err
	}

	s := report.Audit.Summary
	hasAuditViolations := s.DNSBypassBlocked > 0 || s.NonMRSProviders > 0 ||
		(c.failOnShadowing && s.ShadowingPairs > 0)
	failed := (c.strict && hasAuditViolations) || report.Failed > 0

	out := cmd.OutOrStdout()
	if c.asJSON {
		if err := writeJSON(out, report); err != nil {
			return err
		}
		if failed {
			return errQuietFail
		}
		return nil
	}

	_, _ = fmt.Fprintf(out, "Summary: %d rules, %d providers (domain=%d, ipcidr=%d, classical=%d)\n",
		s.TotalRules, s.TotalProviders, s.DomainProviders, s.IPCIDRProviders, s.ClassicalProviders)

	_, _ = fmt.Fprintf(out, "\n[Shadowing] %d rule pairs (%d entries)\n", len(report.Audit.Shadowing), s.ShadowedEntries)
	for _, f := range report.Audit.Shadowing {
		_, _ = fmt.Fprintf(out, "  rule[%d] %s (%s) shadows rule[%d] %s (%s): %d entries\n",
			f.EarlierIndex, f.EarlierRule, f.EarlierFinal,
			f.LaterIndex, f.LaterRule, f.LaterFinal, f.Count)
		_, _ = fmt.Fprintf(out, "    samples: %s\n", strings.Join(f.Samples, ", "))
	}

	if report.Audit.DNSBypass != nil {
		_, _ = fmt.Fprintln(out, "\n[DNS Bypass]")
		if report.Audit.DNSBypass.BarrierIndex < 0 {
			_, _ = fmt.Fprintln(out, "  OK: no non-domain barrier before routing end")
		} else {
			_, _ = fmt.Fprintf(out, "  Barrier: rule[%d] %s (behavior=%s)\n",
				report.Audit.DNSBypass.BarrierIndex, report.Audit.DNSBypass.BarrierRule, report.Audit.DNSBypass.BarrierBehavior)
			_, _ = fmt.Fprintf(out, "  Blocked DIRECT domain rules (%d):\n", len(report.Audit.DNSBypass.BlockedDirectRules))
			for _, r := range report.Audit.DNSBypass.BlockedDirectRules {
				_, _ = fmt.Fprintf(out, "    - %s\n", r)
			}
		}
	}

	_, _ = fmt.Fprintf(out, "\n[Non-MRS Providers] (%d)\n", len(report.Audit.NonMRS))
	for _, p := range report.Audit.NonMRS {
		_, _ = fmt.Fprintf(out, "  %-20s total=%-6d class=%-25s types=%s\n",
			p.Name, p.TotalRules, p.Classification, formatTypeCounts(p.TypeCounts))
		if len(p.UnsupportedSamples) > 0 {
			_, _ = fmt.Fprintf(out, "    unsupported samples: %s\n", strings.Join(p.UnsupportedSamples, "; "))
		}
	}

	if c.intentsPath != "" {
		_, _ = fmt.Fprintf(out, "\nIntents: %d total, %d passed, %d failed\n",
			report.Total, report.Passed, report.Failed)
		for _, f := range report.Failures {
			_, _ = fmt.Fprintf(out, "  FAIL %-28s (%s) %s: want %q, got %q\n",
				f.Name, f.Target, f.Field, f.Want, f.Got)
		}
	}

	if failed {
		return errQuietFail
	}
	return nil
}
