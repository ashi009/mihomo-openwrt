package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/ashi009/mihomo-openwrt/mihomo/config/tools/rulekit"
)

type stringListFlag []string

func (s *stringListFlag) String() string { return strings.Join(*s, ",") }
func (s *stringListFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	var code int
	switch os.Args[1] {
	case "fetch":
		code = runFetch(os.Args[2:])
	case "sim":
		code = runSim(os.Args[2:])
	case "audit":
		code = runAudit(os.Args[2:])
	case "diff":
		code = runDiff(os.Args[2:])
	case "pack":
		code = runPack(os.Args[2:])
	case "build":
		code = runBuild(os.Args[2:])
	case "serve":
		code = runServe(os.Args[2:])
	case "-h", "--help", "help":
		printUsage()
		code = 0
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", os.Args[1])
		printUsage()
		code = 2
	}
	os.Exit(code)
}

func printUsage() {
	fmt.Fprintln(os.Stderr, `Usage: rulekit <command> [flags]

Commands:
  fetch   Download http rule-providers referenced by a config into local cache
  sim     Evaluate queries or intent assertions using mihomo's real matchers
  audit   Check cross-target shadowing, DNS-bypass barriers, and non-.mrs providers
  diff    Compare routing, DNS-bypass, and DNS-policy behavior between two configs
  pack    Optimize and compile classical/text/yaml rules into .mrs binaries
  build   Fetch manifest sources and compile intent-based .mrs rule-sets
  serve   Start local HTTP API + workbench UI for diff, sim, and audit`)
}

func defaultCacheDir() string {
	if dir, err := os.UserCacheDir(); err == nil && dir != "" {
		return filepath.Join(dir, "rulekit")
	}
	return ".rulekit-cache"
}

func writeJSON(v any) int {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fmt.Fprintf(os.Stderr, "encode json: %v\n", err)
		return 1
	}
	return 0
}

func runFetch(args []string) int {
	fs := flag.NewFlagSet("fetch", flag.ExitOnError)
	cfgPath := fs.String("config", "", "path to mihomo YAML config")
	cacheDir := fs.String("cache", defaultCacheDir(), "cache directory for remote rule-providers")
	force := fs.Bool("force", false, "re-download even if already cached")
	asJSON := fs.Bool("json", false, "output JSON")
	_ = fs.Parse(args)

	if *cfgPath == "" {
		fmt.Fprintln(os.Stderr, "fetch: -config is required")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	results, err := rulekit.Fetch(ctx, *cfgPath, *cacheDir, *force, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fetch: %v\n", err)
		return 1
	}
	if *asJSON {
		return writeJSON(results)
	}
	fmt.Printf("Cache directory: %s\n", *cacheDir)
	for _, r := range results {
		status := "downloaded"
		if r.Cached {
			status = "cached"
		}
		fmt.Printf("  %-20s %-10s %7d B  %s\n", r.Name, status, r.Bytes, r.Path)
	}
	return 0
}

func runSim(args []string) int {
	fs := flag.NewFlagSet("sim", flag.ExitOnError)
	cfgPath := fs.String("config", "", "path to mihomo YAML config")
	cacheDir := fs.String("cache", defaultCacheDir(), "cache directory for remote rule-providers")
	rulesDir := fs.String("rules-dir", "", "optional directory containing local .mrs files")
	all := fs.Bool("all", false, "list all matching rules (including shadowed ones)")
	ip := fs.String("ip", "", "optional destination IP")
	port := fs.Uint("port", 0, "optional destination port")
	netProto := fs.String("net", "tcp", "network protocol (tcp or udp)")
	assertPath := fs.String("assert", "", "YAML assertion file")
	asJSON := fs.Bool("json", false, "output JSON")
	var selects stringListFlag
	fs.Var(&selects, "select", "selector override in Group=Member form (repeatable)")
	_ = fs.Parse(args)

	if *cfgPath == "" {
		fmt.Fprintln(os.Stderr, "sim: -config is required")
		return 2
	}
	overrides, err := parseSelectFlags(selects)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sim: %v\n", err)
		return 2
	}

	snap, err := rulekit.LoadWithOptions(rulekit.LoadOptions{
		ConfigPath: *cfgPath,
		CacheDir:   *cacheDir,
		RulesDir:   *rulesDir,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "sim: %v\n", err)
		return 1
	}
	defer func() { _ = snap.Close() }()

	if *assertPath != "" {
		buf, err := os.ReadFile(*assertPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "sim: read assertions: %v\n", err)
			return 1
		}
		cases, err := rulekit.ParseAssertions(buf)
		if err != nil {
			fmt.Fprintf(os.Stderr, "sim: parse assertions: %v\n", err)
			return 1
		}
		failures := rulekit.Verify(snap, cases)
		if *asJSON {
			code := writeJSON(struct {
				Total    int                        `json:"total"`
				Passed   int                        `json:"passed"`
				Failed   int                        `json:"failed"`
				Failures []rulekit.AssertionFailure `json:"failures,omitempty"`
			}{
				Total:    len(cases),
				Passed:   len(cases) - len(failures),
				Failed:   len(failures),
				Failures: failures,
			})
			if len(failures) > 0 {
				return 1
			}
			return code
		}
		fmt.Printf("Assertions: %d total, %d passed, %d failed\n", len(cases), len(cases)-len(failures), len(failures))
		for _, f := range failures {
			fmt.Printf("  FAIL %-24s (%s) %s: want %q, got %q\n", f.Name, f.Host, f.Field, f.Want, f.Got)
		}
		if len(failures) > 0 {
			return 1
		}
		return 0
	}

	hosts := fs.Args()
	if len(hosts) == 0 && *ip == "" {
		fmt.Fprintln(os.Stderr, "sim: pass one or more hosts, -ip, or -assert <file>")
		return 2
	}
	if len(hosts) == 0 {
		hosts = []string{""}
	}

	results := make([]rulekit.Result, 0, len(hosts))
	for _, h := range hosts {
		results = append(results, rulekit.Eval(snap, rulekit.Query{
			Host:            h,
			IP:              *ip,
			Port:            uint16(*port),
			Network:         *netProto,
			AllMatches:      *all,
			SelectOverrides: overrides,
		}))
	}

	if *asJSON {
		return writeJSON(results)
	}
	for i, r := range results {
		if i > 0 {
			fmt.Println()
		}
		printSimResult(r)
	}
	return 0
}

func parseSelectFlags(items []string) (map[string]string, error) {
	if len(items) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(items))
	for _, item := range items {
		k, v, ok := strings.Cut(item, "=")
		if !ok || strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" {
			return nil, fmt.Errorf("invalid -select %q: expected Group=Member", item)
		}
		out[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return out, nil
}

func printSimResult(r rulekit.Result) {
	subject := r.Query.Host
	if subject == "" {
		subject = r.Query.IP
	} else if r.Query.IP != "" {
		subject += " (" + r.Query.IP + ")"
	}
	fmt.Printf("Query:       %s [%s", subject, r.Query.Network)
	if r.Query.Port > 0 {
		fmt.Printf(":%d", r.Query.Port)
	}
	fmt.Println("]")

	if r.Matched {
		entry := ""
		if r.Match.Entry != "" {
			entry = fmt.Sprintf("  (entry: %s)", r.Match.Entry)
		}
		fmt.Printf("Match:       rule[%d] %s%s\n", r.Match.Index, r.Match.Rule, entry)
	} else {
		fmt.Println("Match:       (none)")
	}
	fmt.Printf("Chain:       %s -> %s\n", strings.Join(r.TargetChain, " -> "), r.FinalOutbound)

	if r.DNSBypassEnabled {
		if r.DNSBypassDecided {
			fmt.Printf("DNS Bypass:  decided=%t direct=%t\n", r.DNSBypassDecided, r.DNSBypassDirect)
		} else {
			fmt.Printf("DNS Bypass:  decided=false direct=false (barrier: %s)\n", r.DNSBypassBarrier)
		}
	}
	if r.DNSPolicy != "" {
		fmt.Printf("DNS Policy:  %s -> [%s]\n", r.DNSPolicy, strings.Join(r.DNSServers, ", "))
	}
	if len(r.AllMatches) > 1 {
		fmt.Println("All Matches:")
		for _, m := range r.AllMatches {
			entry := ""
			if m.Entry != "" {
				entry = " (" + m.Entry + ")"
			}
			fmt.Printf("  - rule[%d] %s%s\n", m.Index, m.Rule, entry)
		}
	}
}

func runAudit(args []string) int {
	fs := flag.NewFlagSet("audit", flag.ExitOnError)
	cfgPath := fs.String("config", "", "path to mihomo YAML config")
	cacheDir := fs.String("cache", defaultCacheDir(), "cache directory for remote rule-providers")
	rulesDir := fs.String("rules-dir", "", "optional directory containing local .mrs files")
	maxSamples := fs.Int("max-samples", 20, "max samples per finding")
	strict := fs.Bool("strict", false, "exit non-zero if shadowing, DNS-bypass barriers, or classical providers are found")
	asJSON := fs.Bool("json", false, "output JSON")
	_ = fs.Parse(args)

	if *cfgPath == "" {
		fmt.Fprintln(os.Stderr, "audit: -config is required")
		return 2
	}
	snap, err := rulekit.LoadWithOptions(rulekit.LoadOptions{
		ConfigPath: *cfgPath,
		CacheDir:   *cacheDir,
		RulesDir:   *rulesDir,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "audit: %v\n", err)
		return 1
	}
	defer func() { _ = snap.Close() }()

	report := rulekit.Audit(snap, rulekit.AuditOptions{MaxSamples: *maxSamples})
	hasViolations := report.Summary.ShadowingPairs > 0 || report.Summary.DNSBypassBlocked > 0 || report.Summary.NonMRSProviders > 0
	if *asJSON {
		if code := writeJSON(report); code != 0 {
			return code
		}
		if *strict && hasViolations {
			return 1
		}
		return 0
	}

	s := report.Summary
	fmt.Printf("Summary: %d rules, %d providers (domain=%d, ipcidr=%d, classical=%d)\n",
		s.TotalRules, s.TotalProviders, s.DomainProviders, s.IPCIDRProviders, s.ClassicalProviders)

	fmt.Printf("\n[Shadowing] %d rule pairs (%d entries)\n", len(report.Shadowing), s.ShadowedEntries)
	for _, f := range report.Shadowing {
		fmt.Printf("  rule[%d] %s (%s) shadows rule[%d] %s (%s): %d entries\n",
			f.EarlierIndex, f.EarlierRule, f.EarlierFinal,
			f.LaterIndex, f.LaterRule, f.LaterFinal, f.Count)
		fmt.Printf("    samples: %s\n", strings.Join(f.Samples, ", "))
	}

	if report.DNSBypass != nil {
		fmt.Println("\n[DNS Bypass]")
		if report.DNSBypass.BarrierIndex < 0 {
			fmt.Println("  OK: no non-domain barrier before routing end")
		} else {
			fmt.Printf("  Barrier: rule[%d] %s (behavior=%s)\n",
				report.DNSBypass.BarrierIndex, report.DNSBypass.BarrierRule, report.DNSBypass.BarrierBehavior)
			fmt.Printf("  Blocked DIRECT domain rules (%d):\n", len(report.DNSBypass.BlockedDirectRules))
			for _, r := range report.DNSBypass.BlockedDirectRules {
				fmt.Printf("    - %s\n", r)
			}
		}
	}

	fmt.Printf("\n[Non-MRS Classical Providers] (%d)\n", len(report.NonMRS))
	for _, p := range report.NonMRS {
		fmt.Printf("  %-20s total=%-6d class=%-25s types=%s\n",
			p.Name, p.TotalRules, p.Classification, formatTypeCounts(p.TypeCounts))
		if len(p.UnsupportedSamples) > 0 {
			fmt.Printf("    unsupported samples: %s\n", strings.Join(p.UnsupportedSamples, "; "))
		}
	}
	if *strict && hasViolations {
		return 1
	}
	return 0
}

func formatTypeCounts(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, m[k]))
	}
	return strings.Join(parts, ",")
}

func runDiff(args []string) int {
	fs := flag.NewFlagSet("diff", flag.ExitOnError)
	cfgA := fs.String("a", "", "path to baseline mihomo YAML config A")
	cfgB := fs.String("b", "", "path to candidate mihomo YAML config B")
	cacheDir := fs.String("cache", defaultCacheDir(), "cache directory for remote rule-providers")
	rulesDir := fs.String("rules-dir", "", "optional directory containing local .mrs files")
	queriesPath := fs.String("queries", "", "optional file with extra domains/IPs to probe")
	maxSamples := fs.Int("max-samples", 20, "max samples per change bucket")
	asJSON := fs.Bool("json", false, "output JSON")
	_ = fs.Parse(args)

	if *cfgA == "" || *cfgB == "" {
		fmt.Fprintln(os.Stderr, "diff: -a and -b are required")
		return 2
	}

	var extra []string
	if *queriesPath != "" {
		buf, err := os.ReadFile(*queriesPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "diff: read queries: %v\n", err)
			return 1
		}
		extra = strings.Split(string(buf), "\n")
	}

	snapA, err := rulekit.LoadWithOptions(rulekit.LoadOptions{
		ConfigPath: *cfgA,
		CacheDir:   *cacheDir,
		RulesDir:   *rulesDir,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "diff: load A: %v\n", err)
		return 1
	}
	defer func() { _ = snapA.Close() }()

	snapB, err := rulekit.LoadWithOptions(rulekit.LoadOptions{
		ConfigPath: *cfgB,
		CacheDir:   *cacheDir,
		RulesDir:   *rulesDir,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "diff: load B: %v\n", err)
		return 1
	}
	defer func() { _ = snapB.Close() }()

	report := rulekit.Diff(snapA, snapB, rulekit.DiffOptions{
		ExtraQueries: extra,
		MaxSamples:   *maxSamples,
	})
	if *asJSON {
		return writeJSON(report)
	}

	fmt.Printf("Config A: %d rules, %d providers (domain=%d, ipcidr=%d, classical=%d)\n",
		report.MetricsA.RuleCount, report.MetricsA.ProviderCount,
		report.MetricsA.DomainProviders, report.MetricsA.IPCIDRProviders, report.MetricsA.ClassicalProviders)
	fmt.Printf("Config B: %d rules, %d providers (domain=%d, ipcidr=%d, classical=%d)\n",
		report.MetricsB.RuleCount, report.MetricsB.ProviderCount,
		report.MetricsB.DomainProviders, report.MetricsB.IPCIDRProviders, report.MetricsB.ClassicalProviders)
	fmt.Printf("Probes:   %d total, %d unchanged\n", report.TotalProbes, report.UnchangedProbes)

	printBuckets("Route Changes", report.RouteChanges)
	printBuckets("DNS Bypass Changes", report.DNSBypassChanges)
	printBuckets("DNS Policy Changes", report.DNSPolicyChanges)
	return 0
}

func printBuckets(title string, buckets []rulekit.TransitionBucket) {
	fmt.Printf("\n[%s] (%d buckets)\n", title, len(buckets))
	for _, b := range buckets {
		fmt.Printf("  %-32s -> %-32s : %d\n", b.From, b.To, b.Count)
		fmt.Printf("    samples: %s\n", strings.Join(b.Samples, ", "))
	}
}

func runPack(args []string) int {
	fs := flag.NewFlagSet("pack", flag.ExitOnError)
	domainOut := fs.String("domain-out", "", "output .mrs path for domain rules")
	ipOut := fs.String("ip-out", "", "output .mrs path for ipcidr rules")
	format := fs.String("format", "auto", "input format: auto, classical, domain, ipcidr, mrs")
	maxSamples := fs.Int("max-samples", 20, "max dropped samples to report")
	asJSON := fs.Bool("json", false, "output JSON")
	var excludes stringListFlag
	fs.Var(&excludes, "exclude", "rule file whose domains/IPs should be excluded (repeatable)")
	_ = fs.Parse(args)

	paths := fs.Args()
	if len(paths) == 0 {
		fmt.Fprintln(os.Stderr, "pack: at least one input file is required")
		return 2
	}
	inputs := make([]rulekit.PackInput, 0, len(paths))
	for _, p := range paths {
		inputs = append(inputs, rulekit.PackInput{Path: p, Format: *format})
	}

	res, err := rulekit.Pack(rulekit.PackOptions{
		Inputs:       inputs,
		ExcludePaths: excludes,
		DomainOut:    *domainOut,
		IPOut:        *ipOut,
		MaxSamples:   *maxSamples,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "pack: %v\n", err)
		return 1
	}
	if *asJSON {
		return writeJSON(res)
	}
	fmt.Printf("Input entries: %d\n", res.InputEntries)
	if *domainOut != "" {
		fmt.Printf("Domain .mrs:   %d entries (%d pruned) -> %s\n", res.DomainCount, res.DomainPruned, *domainOut)
	}
	if *ipOut != "" {
		fmt.Printf("IP-CIDR .mrs:  %d entries (%d merged) -> %s\n", res.IPCount, res.IPMerged, *ipOut)
	}
	if len(res.DroppedCounts) > 0 {
		fmt.Printf("Dropped:       %s\n", formatTypeCounts(res.DroppedCounts))
		fmt.Printf("Samples:       %s\n", strings.Join(res.DroppedSamples, "; "))
	}
	return 0
}

func runBuild(args []string) int {
	fs := flag.NewFlagSet("build", flag.ExitOnError)
	manifestPath := fs.String("manifest", "", "path to rule manifest YAML")
	cacheDir := fs.String("cache", defaultCacheDir(), "cache directory for upstream sources")
	outDir := fs.String("out", "dist/rules", "output directory for compiled .mrs files and manifest.json")
	offline := fs.Bool("offline", false, "require all sources to already exist in cache")
	force := fs.Bool("force", false, "re-download all upstream sources")
	asJSON := fs.Bool("json", false, "output JSON")
	_ = fs.Parse(args)

	if *manifestPath == "" {
		fmt.Fprintln(os.Stderr, "build: -manifest is required")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	report, err := rulekit.Build(ctx, rulekit.BuildOptions{
		ManifestPath: *manifestPath,
		CacheDir:     *cacheDir,
		OutDir:       *outDir,
		Offline:      *offline,
		ForceFetch:   *force,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "build: %v\n", err)
		return 1
	}
	if *asJSON {
		return writeJSON(report)
	}
	fmt.Printf("Built %d rule-sets into %s:\n", len(report.Artifacts), *outDir)
	for _, a := range report.Artifacts {
		dropped := ""
		if len(a.DroppedCounts) > 0 {
			dropped = " dropped=" + formatTypeCounts(a.DroppedCounts)
		}
		fmt.Printf("  %-16s %-7s %6d entries (%4d pruned/merged) %7d B  sha256:%s%s\n",
			a.Name, a.Behavior, a.Count, a.PrunedOrMerged, a.Bytes, a.SHA256[:12], dropped)
	}
	return 0
}

func runServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgA := fs.String("a", "", "optional baseline mihomo YAML config A")
	cfgB := fs.String("b", "", "candidate mihomo YAML config B (required)")
	cacheDir := fs.String("cache", defaultCacheDir(), "cache directory for remote rule-providers")
	rulesDir := fs.String("rules-dir", "", "directory containing compiled .mrs files and manifest.json")
	manifestPath := fs.String("manifest", "", "optional rule manifest YAML")
	assertionsPath := fs.String("assertions", "", "optional intent assertions YAML")
	staticDir := fs.String("static", "", "optional static web UI directory (e.g. mihomo/config/tools/rulekit/web/dist)")
	addr := fs.String("addr", "127.0.0.1:8787", "listen address")
	maxSamples := fs.Int("max-samples", 100, "max samples per diff/audit bucket")
	_ = fs.Parse(args)

	if *cfgB == "" {
		fmt.Fprintln(os.Stderr, "serve: -b is required")
		return 2
	}

	handler, closeFn, err := rulekit.NewHandler(rulekit.ServerOptions{
		ConfigA:        *cfgA,
		ConfigB:        *cfgB,
		CacheDir:       *cacheDir,
		RulesDir:       *rulesDir,
		ManifestPath:   *manifestPath,
		AssertionsPath: *assertionsPath,
		StaticDir:      *staticDir,
		MaxSamples:     *maxSamples,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "serve: %v\n", err)
		return 1
	}
	defer func() { _ = closeFn() }()

	srv := &http.Server{
		Addr:              *addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-stop
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	fmt.Printf("Rulekit Workbench ready at http://%s\n", *addr)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "serve: %v\n", err)
		return 1
	}
	return 0
}
