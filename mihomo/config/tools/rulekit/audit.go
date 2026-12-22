package rulekit

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/metacubex/mihomo/component/trie"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	RC "github.com/metacubex/mihomo/rules/common"
	"github.com/metacubex/mihomo/tunnel"
)

// DefaultMaxSamples is the default number of sample entries recorded per audit finding.
const DefaultMaxSamples = 20

// AuditOptions controls deterministic rule-set auditing.
type AuditOptions struct {
	MaxSamples int
}

// AuditSummary summarizes counts across the audited configuration.
type AuditSummary struct {
	TotalRules         int `json:"total_rules"`
	TotalProviders     int `json:"total_providers"`
	DomainProviders    int `json:"domain_providers"`
	IPCIDRProviders    int `json:"ipcidr_providers"`
	ClassicalProviders int `json:"classical_providers"`
	ShadowingPairs     int `json:"shadowing_pairs"`
	ShadowedEntries    int `json:"shadowed_entries"`
	DNSBypassBlocked   int `json:"dns_bypass_blocked"`
	NonMRSProviders    int `json:"non_mrs_providers"`
}

// ShadowFinding groups cross-target shadowing between two ordered rules.
type ShadowFinding struct {
	EarlierIndex  int      `json:"earlier_index"`
	EarlierRule   string   `json:"earlier_rule"`
	EarlierTarget string   `json:"earlier_target"`
	EarlierFinal  string   `json:"earlier_final"`
	LaterIndex    int      `json:"later_index"`
	LaterRule     string   `json:"later_rule"`
	LaterTarget   string   `json:"later_target"`
	LaterFinal    string   `json:"later_final"`
	Count         int      `json:"count"`
	Samples       []string `json:"samples"`
}

// DNSBypassAudit reports whether a non-domain rule blocks tunnel.MatchDomainDirect.
type DNSBypassAudit struct {
	Enabled            bool     `json:"enabled"`
	BarrierIndex       int      `json:"barrier_index"`
	BarrierRule        string   `json:"barrier_rule,omitempty"`
	BarrierBehavior    string   `json:"barrier_behavior,omitempty"`
	BlockedDirectRules []string `json:"blocked_direct_rules,omitempty"`
}

// ProviderMRSStatus classifies a non-.mrs or classical rule-provider.
type ProviderMRSStatus struct {
	Name               string         `json:"name"`
	TotalRules         int            `json:"total_rules"`
	Classification     string         `json:"classification"`
	TypeCounts         map[string]int `json:"type_counts"`
	UnsupportedSamples []string       `json:"unsupported_samples,omitempty"`
}

// AuditReport holds all deterministic findings from (*Snapshot).Audit.
type AuditReport struct {
	Summary   AuditSummary        `json:"summary"`
	Shadowing []ShadowFinding     `json:"shadowing,omitempty"`
	DNSBypass *DNSBypassAudit     `json:"dns_bypass,omitempty"`
	NonMRS    []ProviderMRSStatus `json:"non_mrs,omitempty"`
}

type auditRuleEntry struct {
	index        int
	rule         C.Rule
	text         string
	target       string
	final        string
	isPass       bool
	supportsUDP  bool
	outerIsSrc   bool
	canDomain    bool
	canIP        bool
	providerMeta *providerMeta
}

type shadowKey struct {
	earlier int
	later   int
}

// Audit checks s for cross-target rule shadowing, DNS-bypass barriers, and non-.mrs providers.
func (s *Snapshot) Audit(ctx context.Context, opts AuditOptions) (AuditReport, error) {
	if opts.MaxSamples < 0 {
		return AuditReport{}, fmt.Errorf("max-samples must be >= 0 (got %d)", opts.MaxSamples)
	}
	if s == nil || s.engine == nil {
		return AuditReport{}, errSnapshotClosed
	}
	var report AuditReport
	err := s.engine.withSnapshot(ctx, s, func() error {
		var err error
		report, err = auditLocked(ctx, s, opts)
		return err
	})
	return report, err
}

func cloneAuditReport(r AuditReport) AuditReport {
	out := AuditReport{
		Summary: r.Summary,
	}
	if len(r.Shadowing) > 0 {
		out.Shadowing = make([]ShadowFinding, len(r.Shadowing))
		for i, f := range r.Shadowing {
			f.Samples = slices.Clone(f.Samples)
			out.Shadowing[i] = f
		}
	}
	if r.DNSBypass != nil {
		b := *r.DNSBypass
		b.BlockedDirectRules = slices.Clone(b.BlockedDirectRules)
		out.DNSBypass = &b
	}
	if len(r.NonMRS) > 0 {
		out.NonMRS = make([]ProviderMRSStatus, len(r.NonMRS))
		for i, p := range r.NonMRS {
			p.TypeCounts = maps.Clone(p.TypeCounts)
			p.UnsupportedSamples = slices.Clone(p.UnsupportedSamples)
			out.NonMRS[i] = p
		}
	}
	return out
}

func auditLocked(ctx context.Context, snap *Snapshot, opts AuditOptions) (AuditReport, error) {
	if snap.hasAuditCache && snap.auditCacheSamples == opts.MaxSamples {
		return cloneAuditReport(snap.auditCacheReport), nil
	}
	entries, err := buildAuditEntries(snap)
	if err != nil {
		return AuditReport{}, err
	}

	var report AuditReport
	report.Summary.TotalRules = len(entries)
	report.Summary.TotalProviders = len(snap.providers)
	for _, m := range snap.providers {
		switch m.behavior {
		case P.Domain:
			report.Summary.DomainProviders++
		case P.IPCIDR:
			report.Summary.IPCIDRProviders++
		case P.Classical:
			report.Summary.ClassicalProviders++
		}
	}

	shadowing, err := detectShadowing(ctx, entries, opts.MaxSamples)
	if err != nil {
		return AuditReport{}, err
	}
	report.Shadowing = shadowing
	report.Summary.ShadowingPairs = len(report.Shadowing)
	for _, f := range report.Shadowing {
		report.Summary.ShadowedEntries += f.Count
	}

	if snap.cfg.General.Mode == tunnel.Rule && snap.cfg.DNS != nil && snap.cfg.DNS.Enable && snap.cfg.DNS.CaptureBypassRules {
		bypass := auditDNSBypass(snap, entries)
		report.DNSBypass = &bypass
		report.Summary.DNSBypassBlocked = len(bypass.BlockedDirectRules)
	}

	report.NonMRS = auditNonMRS(snap, opts.MaxSamples)
	report.Summary.NonMRSProviders = len(report.NonMRS)

	snap.hasAuditCache = true
	snap.auditCacheSamples = opts.MaxSamples
	snap.auditCacheReport = cloneAuditReport(report)
	return report, nil
}

func buildAuditEntries(snap *Snapshot) ([]auditRuleEntry, error) {
	var out []auditRuleEntry
	meta := &C.Metadata{}
	for idx, rawRule := range snap.cfg.Rules {
		rule := unwrapRule(rawRule)
		if rule == nil {
			continue
		}
		target := rule.Adapter()
		text := snap.ruleText(idx, rule)
		_, final, isPass, err := unwrapTarget(snap, target, meta)
		if err != nil {
			return nil, fmt.Errorf("rule[%d] %s: %w", idx, text, err)
		}
		adapter, ok := snap.cfg.Proxies[target]
		supportsUDP := !ok || adapter.SupportUDP()
		outerIsSrc := false
		var pMeta *providerMeta
		if rule.RuleType() == C.RuleSet {
			pMeta = snap.providers[rule.Payload()]
			_, _, _, params := RC.ParseRulePayload(text, true)
			outerIsSrc = slices.Contains(params, "src")
		}
		canDomain, canIP := ruleCapabilities(rule, pMeta)
		out = append(out, auditRuleEntry{
			index:        idx,
			rule:         rule,
			text:         text,
			target:       target,
			final:        final,
			isPass:       isPass,
			supportsUDP:  supportsUDP,
			outerIsSrc:   outerIsSrc,
			canDomain:    canDomain,
			canIP:        canIP,
			providerMeta: pMeta,
		})
	}
	return out, nil
}

func ruleCapabilities(rule C.Rule, pMeta *providerMeta) (canDomain, canIP bool) {
	switch rule.RuleType() {
	case C.Domain, C.DomainSuffix, C.DomainKeyword, C.DomainRegex, C.DomainWildcard, C.GEOSITE:
		return true, false
	case C.IPCIDR, C.SrcIPCIDR, C.GEOIP, C.SrcGEOIP, C.IPASN, C.SrcIPASN, C.IPSuffix:
		return false, true
	case C.MATCH:
		return true, true
	case C.RuleSet:
		if pMeta == nil {
			return false, false
		}
		switch pMeta.behavior {
		case P.Domain:
			return true, false
		case P.IPCIDR:
			return false, true
		case P.Classical:
			for _, ce := range pMeta.classicalRules {
				d, ip := ruleCapabilities(ce.rule, nil)
				canDomain = canDomain || d
				canIP = canIP || ip
				if canDomain && canIP {
					return true, true
				}
			}
			return canDomain, canIP
		}
	}
	return false, false
}

func detectShadowing(ctx context.Context, entries []auditRuleEntry, maxSamples int) ([]ShadowFinding, error) {
	findings := make(map[shadowKey]*ShadowFinding)
	helper := C.RuleMatchHelper{}

	recordShadow := func(earlier, later auditRuleEntry, sample string) {
		key := shadowKey{earlier: earlier.index, later: later.index}
		f, ok := findings[key]
		if !ok {
			f = &ShadowFinding{
				EarlierIndex:  earlier.index,
				EarlierRule:   earlier.text,
				EarlierTarget: earlier.target,
				EarlierFinal:  earlier.final,
				LaterIndex:    later.index,
				LaterRule:     later.text,
				LaterTarget:   later.target,
				LaterFinal:    later.final,
			}
			findings[key] = f
		}
		f.Count++
		if len(f.Samples) < maxSamples {
			f.Samples = append(f.Samples, sample)
		}
	}

	var firstMatch *auditRuleEntry
	for j := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		later := entries[j]
		if later.rule.RuleType() == C.MATCH {
			if !later.isPass && firstMatch != nil && firstMatch.target != later.target {
				recordShadow(*firstMatch, later, later.text)
			}
			if !later.isPass && firstMatch == nil && later.supportsUDP {
				firstMatch = &entries[j]
			}
			continue
		}
		if later.isPass {
			continue
		}

		earlierList := entries[:j]
		domainProbes, ipProbes := ruleProbes(later)
		if len(domainProbes) == 0 && len(ipProbes) == 0 {
			if firstMatch != nil && firstMatch.target != later.target {
				recordShadow(*firstMatch, later, later.text)
			}
			continue
		}
		for _, probe := range domainProbes {
			for _, earlier := range earlierList {
				if earlier.isPass || !earlier.canDomain {
					continue
				}
				if earlierCoversDomain(earlier, probe, helper) {
					if earlier.target != later.target {
						recordShadow(earlier, later, probe.label)
					}
					break
				}
			}
		}
		for _, probe := range ipProbes {
			for _, earlier := range earlierList {
				if earlier.isPass || !earlier.canIP {
					continue
				}
				if earlierCoversPrefix(earlier, probe.prefix, probe.isSrc, helper) {
					if earlier.target != later.target {
						recordShadow(earlier, later, probe.label)
					}
					break
				}
			}
		}
	}

	out := make([]ShadowFinding, 0, len(findings))
	for _, f := range findings {
		out = append(out, *f)
	}
	slices.SortFunc(out, func(a, b ShadowFinding) int {
		return cmp.Or(
			cmp.Compare(a.EarlierIndex, b.EarlierIndex),
			cmp.Compare(a.LaterIndex, b.LaterIndex),
		)
	})
	return out, nil
}

func singleIPMeta(addr netip.Addr, isSrc bool) *C.Metadata {
	if isSrc {
		return &C.Metadata{SrcIP: addr}
	}
	return &C.Metadata{DstIP: addr}
}

func prefixCovers(raw string, target netip.Prefix) bool {
	p, err := netip.ParsePrefix(raw)
	if err != nil {
		return false
	}
	p = p.Masked()
	target = target.Masked()
	return p.Bits() <= target.Bits() && p.Contains(target.Addr())
}

func earlierCoversPrefix(earlier auditRuleEntry, prefix netip.Prefix, isSrc bool, helper C.RuleMatchHelper) bool {
	prefix = prefix.Masked()
	switch earlier.rule.RuleType() {
	case C.MATCH:
		return earlier.supportsUDP
	case C.IPCIDR:
		return !isSrc && prefixCovers(earlier.rule.Payload(), prefix)
	case C.SrcIPCIDR:
		return isSrc && prefixCovers(earlier.rule.Payload(), prefix)
	case C.RuleSet:
		if earlier.providerMeta == nil {
			return false
		}
		switch earlier.providerMeta.behavior {
		case P.IPCIDR:
			if earlier.outerIsSrc != isSrc {
				return false
			}
			for _, ep := range earlier.providerMeta.ipCIDREntries {
				ep = ep.Masked()
				if ep.Bits() <= prefix.Bits() && ep.Contains(prefix.Addr()) {
					return true
				}
			}
			return false
		case P.Classical:
			for _, ce := range earlier.providerMeta.classicalRules {
				switch ce.ruleType {
				case C.IPCIDR:
					if earlier.outerIsSrc == isSrc && prefixCovers(ce.rule.Payload(), prefix) {
						return true
					}
				case C.SrcIPCIDR:
					if earlier.outerIsSrc != isSrc && prefixCovers(ce.rule.Payload(), prefix) {
						return true
					}
				}
			}
			if prefix.IsSingleIP() {
				matched, _ := earlier.rule.Match(singleIPMeta(prefix.Addr(), isSrc), helper)
				return matched
			}
			return false
		default:
			return false
		}
	default:
		if !prefix.IsSingleIP() {
			return false
		}
		matched, _ := earlier.rule.Match(singleIPMeta(prefix.Addr(), isSrc), helper)
		return matched
	}
}

func earlierCoversDomain(earlier auditRuleEntry, probe domainProbe, helper C.RuleMatchHelper) bool {
	if earlier.rule.RuleType() == C.MATCH {
		return earlier.supportsUDP
	}
	if probe.exact {
		matched, _ := earlier.rule.Match(&C.Metadata{Host: probe.hosts[0]}, helper)
		return matched
	}
	switch earlier.rule.RuleType() {
	case C.DomainSuffix, C.DomainKeyword:
		return earlierMatchesAllHosts(earlier.rule, probe.hosts, helper)
	case C.RuleSet:
		if earlier.providerMeta == nil {
			return false
		}
		switch earlier.providerMeta.behavior {
		case P.Domain:
			return earlierMatchesAllHosts(earlier.rule, probe.hosts, helper)
		case P.Classical:
			for _, ce := range earlier.providerMeta.classicalRules {
				if (ce.ruleType == C.DomainSuffix || ce.ruleType == C.DomainKeyword) &&
					earlierMatchesAllHosts(ce.rule, probe.hosts, helper) {
					return true
				}
			}
			return false
		default:
			return false
		}
	default:
		return false
	}
}

func earlierMatchesAllHosts(rule C.Rule, hosts []string, helper C.RuleMatchHelper) bool {
	if len(hosts) == 0 {
		return false
	}
	for _, h := range hosts {
		if matched, _ := rule.Match(&C.Metadata{Host: h}, helper); !matched {
			return false
		}
	}
	return true
}

type domainProbe struct {
	label string
	hosts []string
	exact bool
}

type ipProbe struct {
	label  string
	prefix netip.Prefix
	isSrc  bool
}

func ruleProbes(entry auditRuleEntry) ([]domainProbe, []ipProbe) {
	if entry.rule.RuleType() == C.RuleSet && entry.providerMeta != nil {
		var domainProbes []domainProbe
		var ipProbes []ipProbe
		meta := entry.providerMeta
		switch meta.behavior {
		case P.Domain:
			domainProbes = make([]domainProbe, 0, len(meta.domainEntries))
			for _, e := range meta.domainEntries {
				if hosts, exact := domainPatternProbes(e); len(hosts) > 0 {
					domainProbes = append(domainProbes, domainProbe{label: e, hosts: hosts, exact: exact})
				}
			}
		case P.IPCIDR:
			ipProbes = make([]ipProbe, 0, len(meta.ipCIDREntries))
			for _, p := range meta.ipCIDREntries {
				ipProbes = append(ipProbes, ipProbe{label: p.String(), prefix: p, isSrc: entry.outerIsSrc})
			}
		case P.Classical:
			for _, ce := range meta.classicalRules {
				d, ips := singleRuleProbes(ce.rule, ce.raw)
				domainProbes = append(domainProbes, d...)
				for i := range ips {
					ips[i].isSrc = ips[i].isSrc != entry.outerIsSrc
				}
				ipProbes = append(ipProbes, ips...)
			}
		}
		return domainProbes, ipProbes
	}
	return singleRuleProbes(entry.rule, entry.text)
}

func singleRuleProbes(rule C.Rule, label string) ([]domainProbe, []ipProbe) {
	switch rule.RuleType() {
	case C.Domain:
		return []domainProbe{{label: label, hosts: []string{rule.Payload()}, exact: true}}, nil
	case C.DomainSuffix:
		s := rule.Payload()
		return []domainProbe{{label: label, hosts: []string{s, "rulekit-probe." + s, "a.rulekit-probe." + s}}}, nil
	case C.DomainWildcard:
		if hosts, exact := domainPatternProbes(rule.Payload()); len(hosts) > 0 {
			return []domainProbe{{label: label, hosts: hosts, exact: exact}}, nil
		}
	case C.IPCIDR:
		if p, err := netip.ParsePrefix(rule.Payload()); err == nil {
			return nil, []ipProbe{{label: label, prefix: p, isSrc: false}}
		}
	case C.SrcIPCIDR:
		if p, err := netip.ParsePrefix(rule.Payload()); err == nil {
			return nil, []ipProbe{{label: label, prefix: p, isSrc: true}}
		}
	}
	return nil, nil
}

func domainPatternProbes(pattern string) ([]string, bool) {
	pattern = normalizeHost(pattern)
	if pattern == "" {
		return nil, false
	}
	if base, ok := strings.CutPrefix(pattern, "+."); ok {
		return []string{base, "rulekit-probe." + base, "a.rulekit-probe." + base}, false
	}
	if strings.HasPrefix(pattern, ".") {
		return []string{"rulekit-probe" + pattern, "a.rulekit-probe" + pattern}, false
	}
	if strings.Contains(pattern, "*") {
		if _, err := trie.ValidAndSplitDomain(pattern); err != nil {
			return nil, false
		}
		return []string{strings.ReplaceAll(pattern, "*", "rulekit-probe")}, false
	}
	return []string{pattern}, true
}

func auditDNSBypass(snap *Snapshot, entries []auditRuleEntry) DNSBypassAudit {
	barrierIdx, barrierRule, barrierBehavior := findFirstDNSBypassBarrier(snap)
	res := DNSBypassAudit{
		Enabled:         true,
		BarrierIndex:    barrierIdx,
		BarrierRule:     barrierRule,
		BarrierBehavior: barrierBehavior,
	}
	if barrierIdx < 0 {
		return res
	}
	for _, e := range entries {
		if e.index <= barrierIdx || e.rule.RuleType() == C.MATCH || e.isPass {
			continue
		}
		if e.final == "DIRECT" && e.canDomain {
			res.BlockedDirectRules = append(res.BlockedDirectRules, fmt.Sprintf("rule[%d]: %s", e.index, e.text))
		}
	}
	return res
}

func auditNonMRS(snap *Snapshot, maxSamples int) []ProviderMRSStatus {
	var out []ProviderMRSStatus
	for _, name := range slices.Sorted(maps.Keys(snap.providers)) {
		meta := snap.providers[name]
		if (meta.originalType == "inline" && len(meta.rejectedRules) == 0) || (meta.behavior != P.Classical && meta.format == P.MrsRule) {
			continue
		}
		total := 0
		if rp := snap.cfg.RuleProviders[name]; rp != nil {
			total = rp.Count()
		}
		if meta.behavior != P.Classical {
			out = append(out, ProviderMRSStatus{
				Name:           name,
				TotalRules:     total,
				Classification: "non_mrs_" + strings.ToLower(meta.behavior.String()) + "_" + strings.ToLower(meta.format.String()),
				TypeCounts:     map[string]int{meta.format.String(): total},
			})
			continue
		}
		typeCounts := make(map[string]int)
		var hasDomain, hasIP, hasUnsupported bool
		var unsupportedSamples []string
		addUnsupported := func(raw string) {
			hasUnsupported = true
			if len(unsupportedSamples) < maxSamples {
				unsupportedSamples = append(unsupportedSamples, raw)
			}
		}
		for _, ce := range meta.classicalRules {
			typeCounts[ce.typeName]++
			switch ce.ruleType {
			case C.Domain, C.DomainSuffix:
				hasDomain = true
			case C.IPCIDR:
				hasIP = true
			default:
				addUnsupported(ce.raw)
			}
		}
		if len(meta.rejectedRules) > 0 {
			typeCounts["INVALID"] += len(meta.rejectedRules)
			for _, raw := range meta.rejectedRules {
				addUnsupported(raw)
			}
		}
		class := "empty"
		switch {
		case hasUnsupported:
			class = "has_unsupported"
		case hasDomain && hasIP:
			class = "splittable_domain_ipcidr"
		case hasDomain:
			class = "pure_domain"
		case hasIP:
			class = "pure_ipcidr"
		}
		out = append(out, ProviderMRSStatus{
			Name:               name,
			TotalRules:         total + len(meta.rejectedRules),
			Classification:     class,
			TypeCounts:         typeCounts,
			UnsupportedSamples: unsupportedSamples,
		})
	}
	return out
}
