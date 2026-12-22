package rulekit

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/metacubex/mihomo/adapter/outboundgroup"
	C "github.com/metacubex/mihomo/constant"
)

// ProxyGroupInfo summarizes one proxy group in a loaded Snapshot.
type ProxyGroupInfo struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	Now     string   `json:"now"`
	Options []string `json:"options"`
}

// RuleProviderInfo summarizes one rule-provider in a loaded Snapshot.
type RuleProviderInfo struct {
	Name         string `json:"name"`
	OriginalType string `json:"original_type"`
	Behavior     string `json:"behavior"`
	Format       string `json:"format"`
	Count        int    `json:"count"`
}

// RuleSummary summarizes one active top-level routing rule.
type RuleSummary struct {
	Index  int    `json:"index"`
	Rule   string `json:"rule"`
	Target string `json:"target"`
}

// DNSInfo summarizes the DNS mode, default resolvers, and policy keys.
type DNSInfo struct {
	Enable            bool     `json:"enable"`
	EnhancedMode      string   `json:"enhanced_mode,omitempty"`
	CaptureBypass     bool     `json:"capture_bypass"`
	NameServers       []string `json:"nameservers,omitempty"`
	DirectNameServers []string `json:"direct_nameservers,omitempty"`
	Policies          []string `json:"policies,omitempty"`
}

// SnapshotInfo summarizes the loaded configuration structure.
type SnapshotInfo struct {
	Mode          string             `json:"mode"`
	TotalRules    int                `json:"total_rules"`
	DNS           *DNSInfo           `json:"dns,omitempty"`
	ProxyGroups   []ProxyGroupInfo   `json:"proxy_groups"`
	RuleProviders []RuleProviderInfo `json:"rule_providers"`
	Rules         []RuleSummary      `json:"rules,omitempty"`
}

// ProviderProbe describes one host/ip lookup against loaded rule-providers.
type ProviderProbe struct {
	Host string `json:"host,omitempty"`
	IP   string `json:"ip,omitempty"`
}

// ProviderSearchResult groups matching rule-providers for one probe.
type ProviderSearchResult struct {
	Probe   ProviderProbe   `json:"probe"`
	Matches []ProviderMatch `json:"matches,omitempty"`
}

// RuleRef identifies one top-level routing rule referencing a rule-provider
// (directly or via logic rules).
type RuleRef struct {
	Index       int    `json:"index"`
	Rule        string `json:"rule"`
	Target      string `json:"target"`
	Final       string `json:"final"`
	RuleMatches bool   `json:"rule_matches"`
}

// ProviderMatch reports a rule-provider whose entries match a search probe.
type ProviderMatch struct {
	Name        string    `json:"name"`
	Behavior    string    `json:"behavior"`
	Format      string    `json:"format"`
	Count       int       `json:"count"`
	UsedByRules []RuleRef `json:"used_by_rules,omitempty"`
}

// Inspect returns high-level metadata about proxy groups, rule-providers, and DNS settings.
func (s *Snapshot) Inspect(ctx context.Context) (SnapshotInfo, error) {
	if s == nil || s.engine == nil {
		return SnapshotInfo{}, errSnapshotClosed
	}
	var info SnapshotInfo
	err := s.engine.withSnapshot(ctx, s, func() error {
		info = SnapshotInfo{
			Mode:       s.cfg.General.Mode.String(),
			TotalRules: len(s.cfg.Rules),
		}
		if s.cfg.DNS != nil {
			dnsInfo := &DNSInfo{
				Enable:            s.cfg.DNS.Enable,
				EnhancedMode:      s.cfg.DNS.EnhancedMode.String(),
				CaptureBypass:     s.cfg.DNS.CaptureBypassRules || s.cfg.DNS.CaptureBypass != nil,
				NameServers:       formatNameServers(s.cfg.DNS.NameServer),
				DirectNameServers: formatNameServers(s.cfg.DNS.DirectNameServer),
			}
			for _, p := range s.cfg.DNS.NameServerPolicy {
				if p.Matcher != nil {
					dnsInfo.Policies = append(dnsInfo.Policies, matcherLabel(p.Matcher))
				} else {
					dnsInfo.Policies = append(dnsInfo.Policies, p.Domain)
				}
			}
			info.DNS = dnsInfo
		}
		for idx, rawRule := range s.cfg.Rules {
			rule := unwrapRule(rawRule)
			if rule == nil {
				continue
			}
			info.Rules = append(info.Rules, RuleSummary{
				Index:  idx,
				Rule:   s.ruleText(idx, rule),
				Target: rule.Adapter(),
			})
		}
		for _, name := range slices.Sorted(maps.Keys(s.cfg.Proxies)) {
			pg, ok := s.cfg.Proxies[name].Adapter().(outboundgroup.ProxyGroup)
			if !ok {
				continue
			}
			proxies := pg.Proxies()
			options := make([]string, 0, len(proxies))
			for _, p := range proxies {
				options = append(options, p.Name())
			}
			info.ProxyGroups = append(info.ProxyGroups, ProxyGroupInfo{
				Name:    name,
				Type:    pg.Type().String(),
				Now:     pg.Now(),
				Options: options,
			})
		}
		for _, name := range slices.Sorted(maps.Keys(s.cfg.RuleProviders)) {
			rp := s.cfg.RuleProviders[name]
			meta := s.providers[name]
			var origType, format string
			if meta != nil {
				origType = meta.originalType
				format = meta.format.String()
			}
			info.RuleProviders = append(info.RuleProviders, RuleProviderInfo{
				Name:         name,
				OriginalType: origType,
				Behavior:     rp.Behavior().String(),
				Format:       format,
				Count:        rp.Count(),
			})
		}
		return nil
	})
	return info, err
}

// EvalBatch evaluates queries under a single pinned engine lock.
func (s *Snapshot) EvalBatch(ctx context.Context, queries []Query) ([]Result, error) {
	if s == nil || s.engine == nil {
		return nil, errSnapshotClosed
	}
	results := make([]Result, 0, len(queries))
	err := s.engine.withSnapshot(ctx, s, func() error {
		for _, q := range queries {
			if err := ctx.Err(); err != nil {
				return err
			}
			res, err := evalLocked(s, q)
			if err != nil {
				return err
			}
			results = append(results, res)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return results, nil
}

// SearchProviders returns every rule-provider whose entries match host and/or ip,
// annotated with the top-level routing rules that reference each provider.
func (s *Snapshot) SearchProviders(ctx context.Context, host, ip string) ([]ProviderMatch, error) {
	results, err := s.SearchProvidersBatch(ctx, []ProviderProbe{{Host: host, IP: ip}})
	if err != nil {
		return nil, err
	}
	return results[0].Matches, nil
}

// SearchProvidersBatch evaluates multiple host/ip probes against loaded rule-providers
// under a single pinned engine lock.
func (s *Snapshot) SearchProvidersBatch(ctx context.Context, probes []ProviderProbe) ([]ProviderSearchResult, error) {
	if len(probes) == 0 {
		return nil, errors.New("probes must not be empty")
	}
	type normalizedProbe struct {
		probe    ProviderProbe
		metadata *C.Metadata
	}
	norm := make([]normalizedProbe, len(probes))
	for i, p := range probes {
		q, metadata, err := validateAndNormalizeQuery(Query{Host: p.Host, IP: p.IP})
		if err != nil {
			return nil, fmt.Errorf("probe[%d]: %w", i, err)
		}
		norm[i] = normalizedProbe{
			probe:    ProviderProbe{Host: q.Host, IP: q.IP},
			metadata: metadata,
		}
	}
	if s == nil || s.engine == nil {
		return nil, errSnapshotClosed
	}
	results := make([]ProviderSearchResult, len(norm))
	err := s.engine.withSnapshot(ctx, s, func() error {
		for i, item := range norm {
			matches, err := searchProvidersLocked(ctx, s, item.metadata)
			if err != nil {
				return err
			}
			results[i] = ProviderSearchResult{
				Probe:   item.probe,
				Matches: matches,
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return results, nil
}

func searchProvidersLocked(ctx context.Context, s *Snapshot, metadata *C.Metadata) ([]ProviderMatch, error) {
	var matches []ProviderMatch
	helper := C.RuleMatchHelper{}
	var matchIdx map[string]int
	for _, name := range slices.Sorted(maps.Keys(s.cfg.RuleProviders)) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		rp := s.cfg.RuleProviders[name]
		if !rp.Match(metadata, helper) {
			continue
		}
		var format string
		if meta := s.providers[name]; meta != nil {
			format = meta.format.String()
		}
		if matchIdx == nil {
			matchIdx = make(map[string]int)
		}
		matchIdx[name] = len(matches)
		matches = append(matches, ProviderMatch{
			Name:     name,
			Behavior: rp.Behavior().String(),
			Format:   format,
			Count:    rp.Count(),
		})
	}
	if len(matches) == 0 {
		return nil, nil
	}

	matchHelper := newRuleMatchHelper(s, metadata)
	for idx, rawRule := range s.cfg.Rules {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		rule := unwrapRule(rawRule)
		if rule == nil {
			continue
		}
		var matchedNames []string
		for _, name := range rule.ProviderNames() {
			if _, ok := matchIdx[name]; !ok || slices.Contains(matchedNames, name) {
				continue
			}
			matchedNames = append(matchedNames, name)
		}
		if len(matchedNames) == 0 {
			continue
		}
		target := rule.Adapter()
		text := s.ruleText(idx, rule)
		ruleMatches, matchedTarget := rule.Match(metadata, matchHelper)
		if ruleMatches && matchedTarget != "" {
			target = matchedTarget
		}
		var final string
		if rule.RuleType() != C.SubRules || (ruleMatches && matchedTarget != "") {
			var err error
			_, final, _, err = unwrapTarget(s, target, metadata)
			if err != nil {
				return nil, fmt.Errorf("rule[%d] %s: %w", idx, text, err)
			}
		}
		ref := RuleRef{
			Index:       idx,
			Rule:        text,
			Target:      target,
			Final:       final,
			RuleMatches: ruleMatches,
		}
		for _, name := range matchedNames {
			i := matchIdx[name]
			matches[i].UsedByRules = append(matches[i].UsedByRules, ref)
		}
	}
	return matches, nil
}
