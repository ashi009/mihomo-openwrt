package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ashi009/mihomo-openwrt/mihomo/config/tools/rulekit"
	"github.com/spf13/cobra"
)

func newSimCmd() *cobra.Command {
	c := &simCmd{
		cacheDir: defaultCacheDir(),
		netProto: "tcp",
	}
	cmd := &cobra.Command{
		Use:   "sim [host...]",
		Short: "Evaluate queries or intent assertions using mihomo's real matchers",
		RunE:  c.run,
	}
	flags := cmd.Flags()
	flags.StringVar(&c.cfgPath, "config", "", "path to mihomo YAML config")
	_ = cmd.MarkFlagRequired("config")
	flags.StringVar(&c.cacheDir, "cache", c.cacheDir, "cache directory for remote rule-providers")
	flags.StringVar(&c.rulesDir, "rules-dir", "", "optional directory containing local .mrs files")
	flags.BoolVar(&c.all, "all", false, "list all matching rules (including shadowed ones)")
	flags.StringVar(&c.ip, "ip", "", "optional destination IP")
	flags.Uint16Var(&c.port, "port", 0, "optional destination port")
	flags.StringVar(&c.netProto, "net", c.netProto, "network protocol (tcp or udp)")
	flags.StringVar(&c.assertPath, "assert", "", "YAML assertion file")
	flags.StringArrayVar(&c.selects, "select", nil, "selector override in Group=Member form (repeatable)")
	flags.BoolVar(&c.asJSON, "json", false, "output JSON")
	return cmd
}

type simCmd struct {
	cfgPath    string
	cacheDir   string
	rulesDir   string
	all        bool
	ip         string
	port       uint16
	netProto   string
	assertPath string
	selects    []string
	asJSON     bool
}

func (c *simCmd) run(cmd *cobra.Command, args []string) error {
	overrides, err := parseSelectFlags(c.selects)
	if err != nil {
		return err
	}
	if c.assertPath == "" && len(args) == 0 && c.ip == "" {
		return fmt.Errorf("pass one or more hosts, --ip, or --assert <file>")
	}

	snap, err := rulekit.LoadWithOptions(rulekit.LoadOptions{
		ConfigPath: c.cfgPath,
		CacheDir:   c.cacheDir,
		RulesDir:   c.rulesDir,
	})
	if err != nil {
		return err
	}
	defer func() { _ = snap.Close() }()

	out := cmd.OutOrStdout()
	if c.assertPath != "" {
		buf, err := os.ReadFile(c.assertPath)
		if err != nil {
			return fmt.Errorf("read assertions: %w", err)
		}
		cases, err := rulekit.ParseAssertions(buf)
		if err != nil {
			return fmt.Errorf("parse assertions: %w", err)
		}
		failures := rulekit.Verify(snap, cases)
		if c.asJSON {
			if err := writeJSON(out, struct {
				Total    int                        `json:"total"`
				Passed   int                        `json:"passed"`
				Failed   int                        `json:"failed"`
				Failures []rulekit.AssertionFailure `json:"failures,omitempty"`
			}{
				Total:    len(cases),
				Passed:   len(cases) - len(failures),
				Failed:   len(failures),
				Failures: failures,
			}); err != nil {
				return err
			}
			if len(failures) > 0 {
				return errQuietFail
			}
			return nil
		}
		_, _ = fmt.Fprintf(out, "Assertions: %d total, %d passed, %d failed\n", len(cases), len(cases)-len(failures), len(failures))
		for _, f := range failures {
			_, _ = fmt.Fprintf(out, "  FAIL %-24s (%s) %s: want %q, got %q\n", f.Name, f.Host, f.Field, f.Want, f.Got)
		}
		if len(failures) > 0 {
			return errQuietFail
		}
		return nil
	}

	hosts := args
	if len(hosts) == 0 {
		hosts = []string{""}
	}
	results := make([]rulekit.Result, 0, len(hosts))
	for _, h := range hosts {
		results = append(results, rulekit.Eval(snap, rulekit.Query{
			Host:            h,
			IP:              c.ip,
			Port:            c.port,
			Network:         c.netProto,
			AllMatches:      c.all,
			SelectOverrides: overrides,
		}))
	}

	if c.asJSON {
		return writeJSON(out, results)
	}
	for i, r := range results {
		if i > 0 {
			_, _ = fmt.Fprintln(out)
		}
		printSimResult(out, r)
	}
	return nil
}

func parseSelectFlags(items []string) (map[string]string, error) {
	if len(items) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(items))
	for _, item := range items {
		k, v, ok := strings.Cut(item, "=")
		if !ok || strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" {
			return nil, fmt.Errorf("invalid --select %q: expected Group=Member", item)
		}
		out[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return out, nil
}

func printSimResult(out io.Writer, r rulekit.Result) {
	subject := r.Query.Host
	if subject == "" {
		subject = r.Query.IP
	} else if r.Query.IP != "" {
		subject += " (" + r.Query.IP + ")"
	}
	_, _ = fmt.Fprintf(out, "Query:       %s [%s", subject, r.Query.Network)
	if r.Query.Port > 0 {
		_, _ = fmt.Fprintf(out, ":%d", r.Query.Port)
	}
	_, _ = fmt.Fprintln(out, "]")

	if r.Matched {
		entry := ""
		if r.Match.Entry != "" {
			entry = fmt.Sprintf("  (entry: %s)", r.Match.Entry)
		}
		_, _ = fmt.Fprintf(out, "Match:       rule[%d] %s%s\n", r.Match.Index, r.Match.Rule, entry)
	} else {
		_, _ = fmt.Fprintln(out, "Match:       (none)")
	}
	_, _ = fmt.Fprintf(out, "Chain:       %s -> %s\n", strings.Join(r.TargetChain, " -> "), r.FinalOutbound)

	if r.DNSBypassEnabled {
		if r.DNSBypassDecided {
			_, _ = fmt.Fprintf(out, "DNS Bypass:  decided=%t direct=%t\n", r.DNSBypassDecided, r.DNSBypassDirect)
		} else {
			_, _ = fmt.Fprintf(out, "DNS Bypass:  decided=false direct=false (barrier: %s)\n", r.DNSBypassBarrier)
		}
	}
	if r.DNSPolicy != "" {
		_, _ = fmt.Fprintf(out, "DNS Policy:  %s -> [%s]\n", r.DNSPolicy, strings.Join(r.DNSServers, ", "))
	}
	if len(r.AllMatches) > 1 {
		_, _ = fmt.Fprintln(out, "All Matches:")
		for _, m := range r.AllMatches {
			entry := ""
			if m.Entry != "" {
				entry = " (" + m.Entry + ")"
			}
			_, _ = fmt.Fprintf(out, "  - rule[%d] %s%s\n", m.Index, m.Rule, entry)
		}
	}
}
