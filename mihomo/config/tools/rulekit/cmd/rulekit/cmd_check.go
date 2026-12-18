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
		Short: "Audit rules and verify intent assertions against a mihomo config",
		Args:  cobra.NoArgs,
		RunE:  c.run,
	}
	flags := cmd.Flags()
	flags.StringVar(&c.cfgPath, "config", "", "path to mihomo YAML config")
	_ = cmd.MarkFlagRequired("config")
	flags.StringVar(&c.cacheDir, "cache", c.cacheDir, "cache directory for remote rule-providers")
	flags.StringVar(&c.rulesDir, "rules-dir", "", "optional directory containing local .mrs files")
	flags.BoolVar(&c.strictRulesDir, "strict-rules-dir", false, "require all rule-providers to load from --rules-dir without falling back to cache/network")
	flags.StringVar(&c.intentsPath, "intents", "", "optional high-level routing intents YAML for coverage checks")
	flags.StringVar(&c.assertPath, "assert", "", "optional YAML assertion file")
	flags.IntVar(&c.maxSamples, "max-samples", c.maxSamples, "max samples per audit finding")
	flags.BoolVar(&c.strict, "strict", c.strict, "exit non-zero if DNS-bypass barriers or non-.mrs providers are found")
	flags.BoolVar(&c.failOnShadowing, "fail-on-shadowing", false, "exit non-zero if cross-target shadowing pairs are found")
	flags.BoolVar(&c.offline, "offline", false, "require remote rule-providers and geodata to work without network access")
	flags.BoolVar(&c.asJSON, "json", false, "output JSON")
	return cmd
}

type checkCmd struct {
	cfgPath         string
	cacheDir        string
	rulesDir        string
	strictRulesDir  bool
	intentsPath     string
	assertPath      string
	maxSamples      int
	strict          bool
	failOnShadowing bool
	offline         bool
	asJSON          bool
}

type checkAssertionsOutput struct {
	Total    int                        `json:"total"`
	Passed   int                        `json:"passed"`
	Failed   int                        `json:"failed"`
	Failures []rulekit.AssertionFailure `json:"failures,omitempty"`
}

func (c *checkCmd) run(cmd *cobra.Command, _ []string) error {
	if c.intentsPath != "" && c.assertPath == "" {
		return fmt.Errorf("--intents requires --assert")
	}

	snap, err := rulekit.LoadWithOptions(rulekit.LoadOptions{
		Context:        cmd.Context(),
		ConfigPath:     c.cfgPath,
		CacheDir:       c.cacheDir,
		RulesDir:       c.rulesDir,
		StrictRulesDir: c.strictRulesDir,
		Offline:        c.offline,
	})
	if err != nil {
		return err
	}
	defer func() { _ = snap.Close() }()

	report := rulekit.Audit(snap, rulekit.AuditOptions{MaxSamples: c.maxSamples})
	hasAuditViolations := report.Summary.DNSBypassBlocked > 0 || report.Summary.NonMRSProviders > 0 ||
		(c.failOnShadowing && report.Summary.ShadowingPairs > 0)

	var assertOut *checkAssertionsOutput
	var intentGaps []string
	if c.assertPath != "" {
		buf, err := os.ReadFile(c.assertPath)
		if err != nil {
			return fmt.Errorf("read assertions: %w", err)
		}
		cases, err := rulekit.ParseAssertions(buf)
		if err != nil {
			return fmt.Errorf("parse assertions: %w", err)
		}
		passed, failed, failures := rulekit.VerifyCases(snap, cases)
		assertOut = &checkAssertionsOutput{
			Total:    len(cases),
			Passed:   passed,
			Failed:   failed,
			Failures: failures,
		}

		if c.intentsPath != "" {
			ibuf, err := os.ReadFile(c.intentsPath)
			if err != nil {
				return fmt.Errorf("read intents: %w", err)
			}
			intents, err := rulekit.ParseIntents(ibuf)
			if err != nil {
				return fmt.Errorf("parse intents: %w", err)
			}
			intentGaps = rulekit.VerifyIntentCoverage(intents, cases)
		}
	}

	failed := (c.strict && hasAuditViolations) || (assertOut != nil && assertOut.Failed > 0) || len(intentGaps) > 0

	out := cmd.OutOrStdout()
	if c.asJSON {
		if err := writeJSON(out, struct {
			Audit      rulekit.AuditReport    `json:"audit"`
			Assertions *checkAssertionsOutput `json:"assertions,omitempty"`
			IntentGaps []string               `json:"intent_gaps,omitempty"`
		}{
			Audit:      report,
			Assertions: assertOut,
			IntentGaps: intentGaps,
		}); err != nil {
			return err
		}
		if failed {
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

	_, _ = fmt.Fprintf(out, "\n[Non-MRS Providers] (%d)\n", len(report.NonMRS))
	for _, p := range report.NonMRS {
		_, _ = fmt.Fprintf(out, "  %-20s total=%-6d class=%-25s types=%s\n",
			p.Name, p.TotalRules, p.Classification, formatTypeCounts(p.TypeCounts))
		if len(p.UnsupportedSamples) > 0 {
			_, _ = fmt.Fprintf(out, "    unsupported samples: %s\n", strings.Join(p.UnsupportedSamples, "; "))
		}
	}

	if assertOut != nil {
		_, _ = fmt.Fprintf(out, "\nAssertions: %d total, %d passed, %d failed\n",
			assertOut.Total, assertOut.Passed, assertOut.Failed)
		for _, f := range assertOut.Failures {
			_, _ = fmt.Fprintf(out, "  FAIL %-24s (%s) %s: want %q, got %q\n",
				f.Name, f.Host, f.Field, f.Want, f.Got)
		}
	}
	if len(intentGaps) > 0 {
		_, _ = fmt.Fprintf(out, "\nIntent Coverage Gaps (%d):\n", len(intentGaps))
		for _, g := range intentGaps {
			_, _ = fmt.Fprintf(out, "  - %s\n", g)
		}
	}

	if failed {
		return errQuietFail
	}
	return nil
}
