package rulekit

import (
	"context"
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

// SnapshotInfo summarizes the loaded configuration structure.
type SnapshotInfo struct {
	Mode           string             `json:"mode"`
	TotalRules     int                `json:"total_rules"`
	DNSEnabled     bool               `json:"dns_enabled"`
	DNSBypassRules bool               `json:"dns_bypass_rules"`
	ProxyGroups    []ProxyGroupInfo   `json:"proxy_groups"`
	RuleProviders  []RuleProviderInfo `json:"rule_providers"`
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
			Mode:           s.cfg.General.Mode.String(),
			TotalRules:     len(s.cfg.Rules),
			DNSEnabled:     s.cfg.DNS != nil && s.cfg.DNS.Enable,
			DNSBypassRules: s.cfg.DNS != nil && s.cfg.DNS.CaptureBypassRules,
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
	_, metadata, err := validateAndNormalizeQuery(Query{Host: host, IP: ip})
	if err != nil {
		return nil, err
	}
	if s == nil || s.engine == nil {
		return nil, errSnapshotClosed
	}
	var matches []ProviderMatch
	err = s.engine.withSnapshot(ctx, s, func() error {
		helper := C.RuleMatchHelper{}
		var matchIdx map[string]int
		for _, name := range slices.Sorted(maps.Keys(s.cfg.RuleProviders)) {
			if err := ctx.Err(); err != nil {
				return err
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
			return nil
		}

		matchHelper := newRuleMatchHelper(s, metadata)
		for idx, rawRule := range s.cfg.Rules {
			if err := ctx.Err(); err != nil {
				return err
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
				_, final, _, err = unwrapTarget(s, target, metadata)
				if err != nil {
					return fmt.Errorf("rule[%d] %s: %w", idx, text, err)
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
		return nil
	})
	return matches, err
}
