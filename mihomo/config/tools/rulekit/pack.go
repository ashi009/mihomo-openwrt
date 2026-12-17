package rulekit

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/metacubex/mihomo/component/cidr"
	"github.com/metacubex/mihomo/component/trie"
	P "github.com/metacubex/mihomo/constant/provider"
	RC "github.com/metacubex/mihomo/rules/common"
	RP "github.com/metacubex/mihomo/rules/provider"
	"gopkg.in/yaml.v3"
)

// PackInput defines one input rule file and its optional format override.
type PackInput struct {
	Path   string
	Format string // "auto", "classical", "domain", "ipcidr", "mrs"
}

// PackOptions configures rule optimization and .mrs compilation.
type PackOptions struct {
	Inputs       []PackInput
	ExcludePaths []string
	DomainOut    string
	IPOut        string
	MaxSamples   int
}

// PackResult summarizes compiled .mrs counts and dropped non-MRS entries.
type PackResult struct {
	InputEntries   int            `json:"input_entries"`
	DomainCount    int            `json:"domain_count"`
	DomainPruned   int            `json:"domain_pruned"`
	IPCount        int            `json:"ip_count"`
	IPMerged       int            `json:"ip_merged"`
	DroppedCounts  map[string]int `json:"dropped_counts,omitempty"`
	DroppedSamples []string       `json:"dropped_samples,omitempty"`
}

type parsedPackSet struct {
	totalEntries   int
	domains        []string
	ips            []netip.Prefix
	droppedCounts  map[string]int
	droppedSamples []string
}

// Pack optimizes, deduplicates, and compiles input rules into mihomo .mrs binaries.
func Pack(opts PackOptions) (PackResult, error) {
	if len(opts.Inputs) == 0 {
		return PackResult{}, errors.New("at least one input file is required")
	}
	if opts.DomainOut == "" && opts.IPOut == "" {
		return PackResult{}, errors.New("at least one of -domain-out or -ip-out is required")
	}
	if opts.MaxSamples <= 0 {
		opts.MaxSamples = 20
	}

	collected := parsedPackSet{
		droppedCounts: make(map[string]int),
	}
	for _, in := range opts.Inputs {
		if err := readPackInput(in, &collected, opts.MaxSamples); err != nil {
			return PackResult{}, fmt.Errorf("%s: %w", in.Path, err)
		}
	}

	var excludeDomains *trie.DomainSet
	var excludeIPs *cidr.IpCidrSet
	if len(opts.ExcludePaths) > 0 {
		ex := parsedPackSet{droppedCounts: make(map[string]int)}
		for _, p := range opts.ExcludePaths {
			if err := readPackInput(PackInput{Path: p, Format: "auto"}, &ex, opts.MaxSamples); err != nil {
				return PackResult{}, fmt.Errorf("exclude %s: %w", p, err)
			}
		}
		if len(ex.domains) > 0 {
			var b trie.DomainSetBuilder
			for _, d := range ex.domains {
				_ = b.Insert(d)
			}
			excludeDomains = b.Build()
		}
		if len(ex.ips) > 0 {
			excludeIPs = cidr.NewIpCidrSet()
			for _, p := range ex.ips {
				_ = excludeIPs.AddIpCidr(p)
			}
			_ = excludeIPs.Merge()
		}
	}

	filteredDomains := make([]string, 0, len(collected.domains))
	for _, d := range collected.domains {
		if kept, ok := subtractDomain(excludeDomains, d); ok {
			filteredDomains = append(filteredDomains, kept)
		}
	}
	prunedDomains := minimizeDomains(filteredDomains)

	ipSet := cidr.NewIpCidrSet()
	rawIPCount := 0
	for _, p := range collected.ips {
		if excludeIPs != nil && isPrefixExcluded(excludeIPs, p) {
			continue
		}
		if err := ipSet.AddIpCidr(p); err == nil {
			rawIPCount++
		}
	}
	if err := ipSet.Merge(); err != nil {
		return PackResult{}, fmt.Errorf("merge ipcidrs: %w", err)
	}
	var mergedIPs []string
	ipSet.Foreach(func(p netip.Prefix) bool {
		mergedIPs = append(mergedIPs, p.String())
		return true
	})

	if opts.DomainOut != "" {
		if len(prunedDomains) == 0 {
			return PackResult{}, errors.New("no domain entries remain to write domain .mrs")
		}
		if err := writeMrsFile(opts.DomainOut, prunedDomains, P.Domain); err != nil {
			return PackResult{}, fmt.Errorf("write %s: %w", opts.DomainOut, err)
		}
	}
	if opts.IPOut != "" {
		if len(mergedIPs) == 0 {
			return PackResult{}, errors.New("no ipcidr entries remain to write ip .mrs")
		}
		if err := writeMrsFile(opts.IPOut, mergedIPs, P.IPCIDR); err != nil {
			return PackResult{}, fmt.Errorf("write %s: %w", opts.IPOut, err)
		}
	}

	res := PackResult{
		InputEntries:   collected.totalEntries,
		DomainCount:    len(prunedDomains),
		DomainPruned:   len(filteredDomains) - len(prunedDomains),
		IPCount:        len(mergedIPs),
		IPMerged:       rawIPCount - len(mergedIPs),
		DroppedSamples: collected.droppedSamples,
	}
	if len(collected.droppedCounts) > 0 {
		res.DroppedCounts = collected.droppedCounts
	}
	return res, nil
}

func writeMrsFile(outPath string, lines []string, behavior P.RuleBehavior) error {
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return err
	}
	var mrsBuf bytes.Buffer
	payload := []byte(strings.Join(lines, "\n") + "\n")
	if err := RP.ConvertToMrs(payload, behavior, P.TextRule, &mrsBuf); err != nil {
		return err
	}
	return writeFileAtomic(outPath, mrsBuf.Bytes())
}

func readPackInput(in PackInput, out *parsedPackSet, maxSamples int) error {
	buf, err := os.ReadFile(in.Path)
	if err != nil {
		return err
	}
	format := strings.ToLower(strings.TrimSpace(in.Format))
	if format == "" {
		format = "auto"
	}

	if format == "mrs" || (format == "auto" && (strings.HasSuffix(strings.ToLower(in.Path), ".mrs") || isZstdMagic(buf))) {
		return readMrsInput(buf, out)
	}

	lines, err := extractTextOrYamlLines(buf, in.Path)
	if err != nil {
		return err
	}
	for _, line := range lines {
		out.totalEntries++
		switch format {
		case "auto":
			if strings.Contains(line, ",") {
				parseClassicalPackLine(line, out, maxSamples)
				continue
			}
			if p, err := netip.ParsePrefix(line); err == nil {
				out.ips = append(out.ips, p.Masked())
				continue
			}
			if norm, ok := normalizeDomainPattern(line); ok {
				out.domains = append(out.domains, norm)
				continue
			}
			recordDropped(out, "INVALID", line, maxSamples)
		case "domain":
			norm, ok := normalizeDomainPattern(line)
			if !ok {
				recordDropped(out, "INVALID-DOMAIN", line, maxSamples)
				continue
			}
			out.domains = append(out.domains, norm)
		case "ipcidr":
			p, err := netip.ParsePrefix(line)
			if err != nil {
				recordDropped(out, "INVALID-IPCIDR", line, maxSamples)
				continue
			}
			out.ips = append(out.ips, p.Masked())
		case "classical":
			parseClassicalPackLine(line, out, maxSamples)
		default:
			return fmt.Errorf("unsupported format %q", in.Format)
		}
	}
	return nil
}

func parseClassicalPackLine(line string, out *parsedPackSet, maxSamples int) {
	tp, payload, _, _ := RC.ParseRulePayload(line, false)
	switch tp {
	case "DOMAIN":
		norm, ok := normalizeDomainPattern(payload)
		if !ok {
			recordDropped(out, tp, line, maxSamples)
			return
		}
		out.domains = append(out.domains, norm)
	case "DOMAIN-SUFFIX":
		norm, ok := normalizeDomainPattern("+." + strings.TrimPrefix(payload, "."))
		if !ok {
			recordDropped(out, tp, line, maxSamples)
			return
		}
		out.domains = append(out.domains, norm)
	case "DOMAIN-WILDCARD":
		norm, ok := normalizeDomainPattern(payload)
		if !ok {
			recordDropped(out, tp, line, maxSamples)
			return
		}
		out.domains = append(out.domains, norm)
	case "IP-CIDR", "IP-CIDR6":
		p, err := netip.ParsePrefix(payload)
		if err != nil {
			recordDropped(out, tp, line, maxSamples)
			return
		}
		out.ips = append(out.ips, p.Masked())
	default:
		if tp == "" {
			tp = "UNKNOWN"
		}
		recordDropped(out, tp, line, maxSamples)
	}
}

func readMrsInput(buf []byte, out *parsedPackSet) error {
	var dump bytes.Buffer
	if err := RP.ConvertToMrs(buf, P.Domain, P.MrsRule, &dump); err == nil {
		for _, line := range strings.Split(dump.String(), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			out.totalEntries++
			out.domains = append(out.domains, line)
		}
		return nil
	}
	dump.Reset()
	if err := RP.ConvertToMrs(buf, P.IPCIDR, P.MrsRule, &dump); err == nil {
		for _, line := range strings.Split(dump.String(), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			out.totalEntries++
			if p, pErr := netip.ParsePrefix(line); pErr == nil {
				out.ips = append(out.ips, p.Masked())
			}
		}
		return nil
	}
	return errors.New("failed to decode .mrs as domain or ipcidr")
}

func isZstdMagic(buf []byte) bool {
	return len(buf) >= 4 && buf[0] == 0x28 && buf[1] == 0xb5 && buf[2] == 0x2f && buf[3] == 0xfd
}

func extractTextOrYamlLines(buf []byte, path string) ([]string, error) {
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".yaml" || ext == ".yml" {
		return parseRuleLines(buf, P.YamlRule)
	}
	var doc yamlRulePayload
	if err := yaml.Unmarshal(buf, &doc); err == nil && (len(doc.Payload) > 0 || len(doc.Rules) > 0) {
		if len(doc.Payload) > 0 {
			return filterNonEmptyLines(doc.Payload), nil
		}
		return filterNonEmptyLines(doc.Rules), nil
	}
	return parseRuleLines(buf, P.TextRule)
}

func normalizeDomainPattern(pattern string) (string, bool) {
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	if pattern == "" || strings.ContainsRune(pattern, '/') {
		return "", false
	}
	if _, err := trie.ValidAndSplitDomain(pattern); err != nil {
		return "", false
	}
	return pattern, true
}

func recordDropped(out *parsedPackSet, tp, raw string, maxSamples int) {
	out.droppedCounts[tp]++
	if len(out.droppedSamples) < maxSamples {
		out.droppedSamples = append(out.droppedSamples, raw)
	}
}

func subtractDomain(excludeSet *trie.DomainSet, pattern string) (string, bool) {
	if excludeSet == nil {
		return pattern, true
	}
	if strings.HasPrefix(pattern, "+.") {
		base := pattern[2:]
		apexExcluded := excludeSet.Has(base)
		subExcluded := excludeSet.Has("rulekit-probe." + base)
		switch {
		case apexExcluded && subExcluded:
			return "", false
		case apexExcluded:
			return "." + base, true
		case subExcluded:
			return base, true
		default:
			return pattern, true
		}
	}
	if isDomainExcluded(excludeSet, pattern) {
		return "", false
	}
	return pattern, true
}

func isDomainExcluded(excludeSet *trie.DomainSet, pattern string) bool {
	hosts := domainPatternProbes(pattern)
	if len(hosts) == 0 {
		return false
	}
	for _, h := range hosts {
		if !excludeSet.Has(h) {
			return false
		}
	}
	return true
}

func isPrefixExcluded(excludeSet *cidr.IpCidrSet, p netip.Prefix) bool {
	if !excludeSet.IsContain(p.Addr()) {
		return false
	}
	return excludeSet.IsContain(prefixLastAddr(p))
}

func prefixLastAddr(p netip.Prefix) netip.Addr {
	p = p.Masked()
	if p.Addr().Is4() {
		a := p.Addr().As4()
		hostBits := 32 - p.Bits()
		v := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
		if hostBits > 0 {
			v |= (uint32(1) << hostBits) - 1
		}
		return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
	}
	a := p.Addr().As16()
	bits := p.Bits()
	for i := bits; i < 128; i++ {
		a[i/8] |= 1 << (7 - uint(i%8))
	}
	return netip.AddrFrom16(a)
}

func minimizeDomains(patterns []string) []string {
	if len(patterns) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(patterns))
	for _, p := range patterns {
		set[p] = struct{}{}
	}
	// Merge exact domain + ".domain" into "+.domain".
	for p := range set {
		if strings.HasPrefix(p, ".") {
			base := p[1:]
			if _, ok := set[base]; ok {
				delete(set, p)
				delete(set, base)
				set["+."+base] = struct{}{}
			}
		}
	}

	out := make([]string, 0, len(set))
	for p := range set {
		if isCoveredByBroaderDomain(p, set) {
			continue
		}
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func isCoveredByBroaderDomain(pattern string, set map[string]struct{}) bool {
	switch {
	case strings.HasPrefix(pattern, "+."):
		base := pattern[2:]
		return hasAncestorSuffix(base, set)
	case strings.HasPrefix(pattern, "."):
		base := pattern[1:]
		if _, ok := set["+."+base]; ok {
			return true
		}
		return hasAncestorSuffix(base, set)
	case strings.HasPrefix(pattern, "*."):
		base := pattern[2:]
		if _, ok := set["+."+base]; ok {
			return true
		}
		if _, ok := set["."+base]; ok {
			return true
		}
		return hasAncestorSuffix(base, set)
	case !strings.Contains(pattern, "*"):
		if _, ok := set["+."+pattern]; ok {
			return true
		}
		if idx := strings.IndexByte(pattern, '.'); idx > 0 {
			parent := pattern[idx+1:]
			if _, ok := set["*."+parent]; ok {
				return true
			}
		}
		return hasAncestorSuffix(pattern, set)
	default:
		return false
	}
}

func hasAncestorSuffix(domain string, set map[string]struct{}) bool {
	cur := domain
	for {
		idx := strings.IndexByte(cur, '.')
		if idx < 0 || idx+1 >= len(cur) {
			return false
		}
		parent := cur[idx+1:]
		if _, ok := set["+."+parent]; ok {
			return true
		}
		if _, ok := set["."+parent]; ok {
			return true
		}
		cur = parent
	}
}
