package rulekit

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/metacubex/mihomo/component/trie"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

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
	canDomain    bool
	canIP        bool
	providerMeta *providerMeta
}

type shadowKey struct {
	earlier int
	later   int
}

// Audit checks s for cross-target rule shadowing, DNS-bypass barriers, and non-.mrs providers.
func (s *Snapshot) Audit(opts AuditOptions) AuditReport {
	engineMu.Lock()
	defer engineMu.Unlock()
	installSnapshotLocked(s)
	return auditLocked(s, opts)
}

func auditLocked(snap *Snapshot, opts AuditOptions) AuditReport {
	if opts.MaxSamples <= 0 {
		opts.MaxSamples = 20
	}
	entries := buildAuditEntries(snap)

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

	report.Shadowing = detectShadowing(entries, opts.MaxSamples)
	report.Summary.ShadowingPairs = len(report.Shadowing)
	for _, f := range report.Shadowing {
		report.Summary.ShadowedEntries += f.Count
	}

	if snap.cfg.DNS != nil && snap.cfg.DNS.CaptureBypassRules {
		bypass := auditDNSBypass(snap, entries)
		report.DNSBypass = &bypass
		report.Summary.DNSBypassBlocked = len(bypass.BlockedDirectRules)
	}

	report.NonMRS = auditNonMRS(snap, opts.MaxSamples)
	report.Summary.NonMRSProviders = len(report.NonMRS)

	return report
}

func buildAuditEntries(snap *Snapshot) []auditRuleEntry {
	var out []auditRuleEntry
	meta := &C.Metadata{}
	for idx, rawRule := range snap.cfg.Rules {
		rule := unwrapRule(rawRule)
		if rule == nil {
			continue
		}
		target := rule.Adapter()
		_, final, isPass := unwrapTarget(snap, target, meta)
		var pMeta *providerMeta
		if rule.RuleType() == C.RuleSet {
			pMeta = snap.providers[rule.Payload()]
		}
		canDomain, canIP := ruleCapabilities(rule, pMeta)
		out = append(out, auditRuleEntry{
			index:        idx,
			rule:         rule,
			text:         formatRule(rule),
			target:       target,
			final:        final,
			isPass:       isPass,
			canDomain:    canDomain,
			canIP:        canIP,
			providerMeta: pMeta,
		})
	}
	return out
}

func ruleCapabilities(rule C.Rule, pMeta *providerMeta) (canDomain, canIP bool) {
	switch rule.RuleType() {
	case C.Domain, C.DomainSuffix, C.DomainKeyword, C.DomainRegex, C.DomainWildcard, C.GEOSITE:
		return true, false
	case C.IPCIDR, C.GEOIP, C.IPASN, C.IPSuffix:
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

func detectShadowing(entries []auditRuleEntry, maxSamples int) []ShadowFinding {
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

	for j, later := range entries {
		if later.rule.RuleType() == C.MATCH || later.isPass {
			continue
		}
		earlierList := entries[:j]
		domainProbes, ipProbes := ruleProbes(later)
		for _, dp := range domainProbes {
			for _, earlier := range earlierList {
				if earlier.isPass || !earlier.canDomain || earlier.target == later.target {
					continue
				}
				if earlierMatchesAnyHost(earlier.rule, dp.hosts, helper) {
					recordShadow(earlier, later, dp.label)
					break
				}
			}
		}
		for _, ipProbe := range ipProbes {
			meta := &C.Metadata{DstIP: ipProbe.addr}
			for _, earlier := range earlierList {
				if earlier.isPass || !earlier.canIP || earlier.target == later.target {
					continue
				}
				if matched, _ := earlier.rule.Match(meta, helper); matched {
					recordShadow(earlier, later, ipProbe.label)
					break
				}
			}
		}
	}

	out := make([]ShadowFinding, 0, len(findings))
	for _, f := range findings {
		out = append(out, *f)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].EarlierIndex != out[j].EarlierIndex {
			return out[i].EarlierIndex < out[j].EarlierIndex
		}
		return out[i].LaterIndex < out[j].LaterIndex
	})
	return out
}

func earlierMatchesAnyHost(rule C.Rule, hosts []string, helper C.RuleMatchHelper) bool {
	for _, h := range hosts {
		if matched, _ := rule.Match(&C.Metadata{Host: h}, helper); matched {
			return true
		}
	}
	return false
}

type domainProbe struct {
	label string
	hosts []string
}

type ipProbe struct {
	label string
	addr  netip.Addr
}

func ruleProbes(entry auditRuleEntry) ([]domainProbe, []ipProbe) {
	if entry.rule.RuleType() == C.RuleSet && entry.providerMeta != nil {
		var dps []domainProbe
		var ips []ipProbe
		meta := entry.providerMeta
		switch meta.behavior {
		case P.Domain:
			dps = make([]domainProbe, 0, len(meta.domainEntries))
			for _, e := range meta.domainEntries {
				if hosts := domainPatternProbes(e); len(hosts) > 0 {
					dps = append(dps, domainProbe{label: e, hosts: hosts})
				}
			}
		case P.IPCIDR:
			ips = make([]ipProbe, 0, len(meta.ipCIDREntries))
			for _, p := range meta.ipCIDREntries {
				ips = append(ips, ipProbe{label: p.String(), addr: p.Addr()})
			}
		case P.Classical:
			for _, ce := range meta.classicalRules {
				d, ip := singleRuleProbes(ce.rule, ce.raw)
				dps = append(dps, d...)
				ips = append(ips, ip...)
			}
		}
		return dps, ips
	}
	return singleRuleProbes(entry.rule, entry.text)
}

func singleRuleProbes(rule C.Rule, label string) ([]domainProbe, []ipProbe) {
	switch rule.RuleType() {
	case C.Domain:
		return []domainProbe{{label: label, hosts: []string{rule.Payload()}}}, nil
	case C.DomainSuffix:
		s := rule.Payload()
		return []domainProbe{{label: label, hosts: []string{s, "rulekit-probe." + s}}}, nil
	case C.DomainWildcard:
		if hosts := domainPatternProbes(rule.Payload()); len(hosts) > 0 {
			return []domainProbe{{label: label, hosts: hosts}}, nil
		}
	case C.IPCIDR:
		if p, err := netip.ParsePrefix(rule.Payload()); err == nil {
			return nil, []ipProbe{{label: label, addr: p.Addr()}}
		}
	}
	return nil, nil
}

func domainPatternProbes(pattern string) []string {
	pattern = normalizeHost(pattern)
	if pattern == "" {
		return nil
	}
	switch {
	case strings.HasPrefix(pattern, "+."):
		base := pattern[2:]
		return []string{base, "rulekit-probe." + base}
	case strings.HasPrefix(pattern, "."):
		return []string{"rulekit-probe" + pattern}
	case strings.Contains(pattern, "*"):
		if _, err := trie.ValidAndSplitDomain(pattern); err != nil {
			return nil
		}
		return []string{strings.ReplaceAll(pattern, "*", "rulekit-probe")}
	default:
		return []string{pattern}
	}
}

func auditDNSBypass(snap *Snapshot, entries []auditRuleEntry) DNSBypassAudit {
	bIdx, bRule, bBeh := findFirstDNSBypassBarrier(snap)
	res := DNSBypassAudit{
		Enabled:         true,
		BarrierIndex:    bIdx,
		BarrierRule:     bRule,
		BarrierBehavior: bBeh,
	}
	if bIdx < 0 {
		return res
	}
	for _, e := range entries {
		if e.index <= bIdx || e.rule.RuleType() == C.MATCH || e.isPass {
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
	for _, name := range sortedKeys(snap.providers) {
		meta := snap.providers[name]
		if meta.originalType == "inline" || (meta.behavior != P.Classical && meta.format == P.MrsRule) {
			continue
		}
		if meta.behavior != P.Classical {
			total := len(meta.domainEntries) + len(meta.ipCIDREntries)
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
		for _, ce := range meta.classicalRules {
			typeCounts[ce.typeName]++
			switch ce.ruleType {
			case C.Domain, C.DomainSuffix:
				hasDomain = true
			case C.DomainWildcard:
				if _, err := trie.ValidAndSplitDomain(ce.payload); err == nil {
					hasDomain = true
				} else {
					hasUnsupported = true
					if len(unsupportedSamples) < maxSamples {
						unsupportedSamples = append(unsupportedSamples, ce.raw)
					}
				}
			case C.IPCIDR:
				hasIP = true
			default:
				hasUnsupported = true
				if len(unsupportedSamples) < maxSamples {
					unsupportedSamples = append(unsupportedSamples, ce.raw)
				}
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
			TotalRules:         len(meta.classicalRules),
			Classification:     class,
			TypeCounts:         typeCounts,
			UnsupportedSamples: unsupportedSamples,
		})
	}
	return out
}
