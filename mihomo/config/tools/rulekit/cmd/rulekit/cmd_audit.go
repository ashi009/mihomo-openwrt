package main

import (
	"fmt"
	"strings"

	"github.com/ashi009/mihomo-openwrt/mihomo/config/tools/rulekit"
	"github.com/spf13/cobra"
)

func newAuditCmd() *cobra.Command {
	c := &auditCmd{
		cacheDir:   defaultCacheDir(),
		maxSamples: 20,
	}
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Check cross-target shadowing, DNS-bypass barriers, and non-.mrs providers",
		Args:  cobra.NoArgs,
		RunE:  c.run,
	}
	flags := cmd.Flags()
	flags.StringVar(&c.cfgPath, "config", "", "path to mihomo YAML config")
	_ = cmd.MarkFlagRequired("config")
	flags.StringVar(&c.cacheDir, "cache", c.cacheDir, "cache directory for remote rule-providers")
	flags.StringVar(&c.rulesDir, "rules-dir", "", "optional directory containing local .mrs files")
	flags.IntVar(&c.maxSamples, "max-samples", c.maxSamples, "max samples per finding")
	flags.BoolVar(&c.strict, "strict", false, "exit non-zero if shadowing, DNS-bypass barriers, or classical providers are found")
	flags.BoolVar(&c.asJSON, "json", false, "output JSON")
	return cmd
}

type auditCmd struct {
	cfgPath    string
	cacheDir   string
	rulesDir   string
	maxSamples int
	strict     bool
	asJSON     bool
}

func (c *auditCmd) run(cmd *cobra.Command, _ []string) error {
	snap, err := rulekit.LoadWithOptions(rulekit.LoadOptions{
		ConfigPath: c.cfgPath,
		CacheDir:   c.cacheDir,
		RulesDir:   c.rulesDir,
	})
	if err != nil {
		return err
	}
	defer func() { _ = snap.Close() }()

	report := rulekit.Audit(snap, rulekit.AuditOptions{MaxSamples: c.maxSamples})
	hasViolations := report.Summary.ShadowingPairs > 0 || report.Summary.DNSBypassBlocked > 0 || report.Summary.NonMRSProviders > 0
	out := cmd.OutOrStdout()
	if c.asJSON {
		if err := writeJSON(out, report); err != nil {
			return err
		}
		if c.strict && hasViolations {
			return errQuietFail
		}
		return nil
	}

	s := report.Summary
	_, _ = fmt.Fprintf(out, "Summary: %d rules, %d providers (domain=%d, ipcidr=%d, classical=%d)\n",
		s.TotalRules, s.TotalProviders, s.DomainProviders, s.IPCIDRProviders, s.ClassicalProviders)

	_, _ = fmt.Fprintf(out, "\n[Shadowing] %d rule pairs (%d entries)\n", len(report.Shadowing), s.ShadowedEntries)
	for _, f := range report.Shadowing {
		_, _ = fmt.Fprintf(out, "  rule[%d] %s (%s) shadows rule[%d] %s (%s): %d entries\n",
			f.EarlierIndex, f.EarlierRule, f.EarlierFinal,
			f.LaterIndex, f.LaterRule, f.LaterFinal, f.Count)
		_, _ = fmt.Fprintf(out, "    samples: %s\n", strings.Join(f.Samples, ", "))
	}

	if report.DNSBypass != nil {
		_, _ = fmt.Fprintln(out, "\n[DNS Bypass]")
		if report.DNSBypass.BarrierIndex < 0 {
			_, _ = fmt.Fprintln(out, "  OK: no non-domain barrier before routing end")
		} else {
			_, _ = fmt.Fprintf(out, "  Barrier: rule[%d] %s (behavior=%s)\n",
				report.DNSBypass.BarrierIndex, report.DNSBypass.BarrierRule, report.DNSBypass.BarrierBehavior)
			_, _ = fmt.Fprintf(out, "  Blocked DIRECT domain rules (%d):\n", len(report.DNSBypass.BlockedDirectRules))
			for _, r := range report.DNSBypass.BlockedDirectRules {
				_, _ = fmt.Fprintf(out, "    - %s\n", r)
			}
		}
	}

	_, _ = fmt.Fprintf(out, "\n[Non-MRS Classical Providers] (%d)\n", len(report.NonMRS))
	for _, p := range report.NonMRS {
		_, _ = fmt.Fprintf(out, "  %-20s total=%-6d class=%-25s types=%s\n",
			p.Name, p.TotalRules, p.Classification, formatTypeCounts(p.TypeCounts))
		if len(p.UnsupportedSamples) > 0 {
			_, _ = fmt.Fprintf(out, "    unsupported samples: %s\n", strings.Join(p.UnsupportedSamples, "; "))
		}
	}
	if c.strict && hasViolations {
		return errQuietFail
	}
	return nil
}
