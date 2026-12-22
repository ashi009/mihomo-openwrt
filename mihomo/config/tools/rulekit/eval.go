package rulekit

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/metacubex/mihomo/adapter/outboundgroup"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/tunnel"
	"gopkg.in/yaml.v3"
)

const maxUnwrapHops = 16

type selectOverrideError struct {
	err error
}

func (e selectOverrideError) Error() string { return e.err.Error() }
func (e selectOverrideError) Unwrap() error { return e.err }

// Query describes one packet/domain evaluation input for (*Snapshot).Eval.
type Query struct {
	Host            string            `yaml:"host,omitempty" json:"host,omitempty"`
	IP              string            `yaml:"ip,omitempty" json:"ip,omitempty"`
	Port            uint16            `yaml:"port,omitempty" json:"port,omitempty"`
	Network         string            `yaml:"network,omitempty" json:"network,omitempty"`
	SelectOverrides map[string]string `yaml:"select,omitempty" json:"select_overrides,omitempty"`
}

// MatchInfo describes the rule that matched a query.
type MatchInfo struct {
	Index    int    `json:"index"`
	Rule     string `json:"rule"`
	RuleType string `json:"rule_type"`
	Provider string `json:"provider,omitempty"`
	Target   string `json:"target"`
}

// Result captures routing, DNS bypass, and DNS policy outcomes from Mihomo.
type Result struct {
	Query            Query     `json:"query"`
	Matched          bool      `json:"matched"`
	Match            MatchInfo `json:"match,omitempty"`
	TargetChain      []string  `json:"target_chain,omitempty"`
	FinalOutbound    string    `json:"final_outbound,omitempty"`
	DNSBypassEnabled bool      `json:"dns_bypass_enabled"`
	DNSBypassDirect  bool      `json:"dns_bypass_direct"`
	DNSBypassDecided bool      `json:"dns_bypass_decided"`
	DNSBypassBarrier string    `json:"dns_bypass_barrier,omitempty"`
	DNSPolicy        string    `json:"dns_policy,omitempty"`
	DNSServers       []string  `json:"dns_servers,omitempty"`
}

// Expectation defines expected routing and DNS outcomes for an intent assertion.
type Expectation struct {
	Target           string `yaml:"target,omitempty" json:"target,omitempty"`
	Final            string `yaml:"final,omitempty" json:"final,omitempty"`
	Provider         string `yaml:"provider,omitempty" json:"provider,omitempty"`
	DNSBypassDirect  *bool  `yaml:"dns_bypass_direct,omitempty" json:"dns_bypass_direct,omitempty"`
	DNSBypassDecided *bool  `yaml:"dns_bypass_decided,omitempty" json:"dns_bypass_decided,omitempty"`
	DNSPolicy        string `yaml:"dns_policy,omitempty" json:"dns_policy,omitempty"`
}

func (e Expectation) empty() bool {
	return e == (Expectation{})
}

// Assertion is one executable check expanded from intents.yaml.
type Assertion struct {
	Name   string      `json:"name"`
	Intent string      `json:"intent"`
	Query  Query       `json:"query"`
	Expect Expectation `json:"expect"`
}

// AssertionFailure describes one failed expectation from (*Snapshot).Check.
type AssertionFailure struct {
	Name   string `json:"name"`
	Intent string `json:"intent"`
	Target string `json:"target"`
	Field  string `json:"field"`
	Want   string `json:"want"`
	Got    string `json:"got"`
}

// IntentReport summarizes executable intent assertion results without rule-set auditing.
type IntentReport struct {
	Total    int                `json:"total"`
	Passed   int                `json:"passed"`
	Failed   int                `json:"failed"`
	Failures []AssertionFailure `json:"failures,omitempty"`
}

// CheckReport combines deterministic rule auditing with intent assertion results.
type CheckReport struct {
	Audit    AuditReport        `json:"audit"`
	Total    int                `json:"total"`
	Passed   int                `json:"passed"`
	Failed   int                `json:"failed"`
	Failures []AssertionFailure `json:"failures,omitempty"`
}

type intentCaseSpec struct {
	Name   string `yaml:"name,omitempty"`
	Query  `yaml:",inline"`
	Expect Expectation `yaml:"expect"`
}

type intentEntrySpec struct {
	Goal   string           `yaml:"goal"`
	Expect *Expectation     `yaml:"expect,omitempty"`
	Hosts  []string         `yaml:"hosts,omitempty"`
	Cases  []intentCaseSpec `yaml:"cases,omitempty"`
}

// ParseIntents strictly decodes a single-document executable intents.yaml map:
//
//	<intent-id>:
//	  goal: ...
//	  expect: { ... }     # optional default for hosts[]
//	  hosts: [ ... ]      # shorthand probes sharing expect
//	  cases: [ ... ]      # explicit probes with host/ip/port/network/select/expect
func ParseIntents(buf []byte) ([]Assertion, error) {
	dec := yaml.NewDecoder(bytes.NewReader(buf))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("intents YAML is empty")
		}
		return nil, err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("intents YAML must contain a single document")
		}
		return nil, err
	}
	if doc.Kind == 0 || len(doc.Content) == 0 {
		return nil, errors.New("intents YAML is empty")
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, errors.New("intents YAML must be a mapping of intent-id -> spec")
	}
	if len(root.Content) == 0 {
		return nil, errors.New("intents YAML defines no intents")
	}

	type orderedIntent struct {
		rawKey string
		id     string
	}
	ordered := make([]orderedIntent, 0, len(root.Content)/2)
	seenIntents := make(map[string]struct{}, len(root.Content)/2)
	for i := 0; i+1 < len(root.Content); i += 2 {
		keyNode := root.Content[i]
		id := strings.TrimSpace(keyNode.Value)
		if id == "" {
			return nil, fmt.Errorf("intent at line %d has empty id", keyNode.Line)
		}
		if _, dup := seenIntents[id]; dup {
			return nil, fmt.Errorf("duplicate intent id %q", id)
		}
		seenIntents[id] = struct{}{}
		ordered = append(ordered, orderedIntent{rawKey: keyNode.Value, id: id})
	}

	// Decode the full document once so cross-intent YAML anchors work while
	// preserving strict unknown-field validation across every entry.
	var specs map[string]intentEntrySpec
	strictDec := yaml.NewDecoder(bytes.NewReader(buf))
	strictDec.KnownFields(true)
	if err := strictDec.Decode(&specs); err != nil {
		return nil, err
	}

	var out []Assertion
	seenNames := make(map[string]struct{})
	for _, item := range ordered {
		id := item.id
		spec := specs[item.rawKey]
		if strings.TrimSpace(spec.Goal) == "" {
			return nil, fmt.Errorf("intent %q: goal is required", id)
		}
		if len(spec.Hosts) == 0 && len(spec.Cases) == 0 {
			return nil, fmt.Errorf("intent %q: at least one entry in hosts or cases is required", id)
		}
		if len(spec.Hosts) > 0 && (spec.Expect == nil || spec.Expect.empty()) {
			return nil, fmt.Errorf("intent %q: expect is required when hosts is specified", id)
		}

		for _, h := range spec.Hosts {
			host := strings.TrimSpace(h)
			if host == "" {
				return nil, fmt.Errorf("intent %q: host entry must not be empty", id)
			}
			a := Assertion{
				Name:   id + "/" + host,
				Intent: id,
				Query:  Query{Host: host},
				Expect: *spec.Expect,
			}
			if _, dup := seenNames[a.Name]; dup {
				return nil, fmt.Errorf("duplicate assertion name %q", a.Name)
			}
			seenNames[a.Name] = struct{}{}
			out = append(out, a)
		}
		for idx, c := range spec.Cases {
			q, _, err := validateAndNormalizeQuery(c.Query)
			if err != nil {
				return nil, fmt.Errorf("intent %q case[%d]: %w", id, idx, err)
			}
			if c.Expect.empty() {
				return nil, fmt.Errorf("intent %q case[%d]: at least one expect field is required", id, idx)
			}
			name := strings.TrimSpace(c.Name)
			if name == "" {
				name = fmt.Sprintf("%s/%s#%d", id, cmp.Or(q.Host, q.IP), idx)
			}
			if _, dup := seenNames[name]; dup {
				return nil, fmt.Errorf("duplicate assertion name %q", name)
			}
			seenNames[name] = struct{}{}
			out = append(out, Assertion{
				Name:   name,
				Intent: id,
				Query:  q,
				Expect: c.Expect,
			})
		}
	}

	return out, nil
}

// Eval evaluates one query against s using Mihomo's real matchers under its engine lock.
func (s *Snapshot) Eval(ctx context.Context, q Query) (Result, error) {
	if s == nil || s.engine == nil {
		return Result{}, errSnapshotClosed
	}
	var res Result
	err := s.engine.withSnapshot(ctx, s, func() error {
		var err error
		res, err = evalLocked(s, q)
		return err
	})
	return res, err
}

// VerifyIntents evaluates every assertion in cases against s without running rule-set auditing.
func (s *Snapshot) VerifyIntents(ctx context.Context, cases []Assertion) (IntentReport, error) {
	if s == nil || s.engine == nil {
		return IntentReport{}, errSnapshotClosed
	}
	var report IntentReport
	err := s.engine.withSnapshot(ctx, s, func() error {
		var err error
		report, err = verifyIntentsLocked(ctx, s, cases)
		return err
	})
	if err != nil {
		return IntentReport{}, err
	}
	return report, nil
}

// Check audits s and verifies every assertion in cases under a single pinned engine lock.
func (s *Snapshot) Check(ctx context.Context, cases []Assertion, opts AuditOptions) (CheckReport, error) {
	if opts.MaxSamples < 0 {
		return CheckReport{}, fmt.Errorf("max-samples must be >= 0 (got %d)", opts.MaxSamples)
	}
	if s == nil || s.engine == nil {
		return CheckReport{}, errSnapshotClosed
	}
	var report CheckReport
	err := s.engine.withSnapshot(ctx, s, func() error {
		auditReport, err := auditLocked(ctx, s, opts)
		if err != nil {
			return err
		}
		intentReport, err := verifyIntentsLocked(ctx, s, cases)
		if err != nil {
			return err
		}
		report = CheckReport{
			Audit:    auditReport,
			Total:    intentReport.Total,
			Passed:   intentReport.Passed,
			Failed:   intentReport.Failed,
			Failures: intentReport.Failures,
		}
		return nil
	})
	if err != nil {
		return CheckReport{}, err
	}
	return report, nil
}

func verifyIntentsLocked(ctx context.Context, s *Snapshot, cases []Assertion) (IntentReport, error) {
	report := IntentReport{Total: len(cases)}
	for _, c := range cases {
		if err := ctx.Err(); err != nil {
			return IntentReport{}, err
		}
		res, err := evalLocked(s, c.Query)
		var caseFailures []AssertionFailure
		if err != nil {
			var selErr selectOverrideError
			if !errors.As(err, &selErr) {
				return IntentReport{}, fmt.Errorf("assertion %q: %w", c.Name, err)
			}
			caseFailures = []AssertionFailure{{
				Name:   c.Name,
				Intent: c.Intent,
				Target: cmp.Or(c.Query.Host, c.Query.IP),
				Field:  "select",
				Want:   "valid selector override",
				Got:    selErr.Error(),
			}}
		} else {
			caseFailures = checkAssertion(c, res)
		}
		if len(caseFailures) > 0 {
			report.Failed++
			report.Failures = append(report.Failures, caseFailures...)
		} else {
			report.Passed++
		}
	}
	return report, nil
}

func checkAssertion(c Assertion, res Result) []AssertionFailure {
	target := cmp.Or(c.Query.Host, c.Query.IP)
	e := c.Expect
	var failures []AssertionFailure
	add := func(field, want, got string) {
		failures = append(failures, AssertionFailure{
			Name: c.Name, Intent: c.Intent, Target: target, Field: field, Want: want, Got: got,
		})
	}
	if e.Target != "" && res.Match.Target != e.Target {
		add("target", e.Target, res.Match.Target)
	}
	if e.Final != "" && res.FinalOutbound != e.Final {
		add("final", e.Final, res.FinalOutbound)
	}
	if e.Provider != "" && res.Match.Provider != e.Provider {
		add("provider", e.Provider, res.Match.Provider)
	}
	if e.DNSBypassDirect != nil && res.DNSBypassDirect != *e.DNSBypassDirect {
		add("dns_bypass_direct", strconv.FormatBool(*e.DNSBypassDirect), strconv.FormatBool(res.DNSBypassDirect))
	}
	if e.DNSBypassDecided != nil && res.DNSBypassDecided != *e.DNSBypassDecided {
		add("dns_bypass_decided", strconv.FormatBool(*e.DNSBypassDecided), strconv.FormatBool(res.DNSBypassDecided))
	}
	if e.DNSPolicy != "" && res.DNSPolicy != e.DNSPolicy {
		add("dns_policy", e.DNSPolicy, res.DNSPolicy)
	}
	return failures
}

func validateAndNormalizeQuery(q Query) (Query, *C.Metadata, error) {
	q.Host = normalizeHost(q.Host)
	q.IP = strings.TrimSpace(q.IP)
	q.Network = strings.ToLower(cmp.Or(strings.TrimSpace(q.Network), "tcp"))
	if q.Host == "" && q.IP == "" {
		return Query{}, nil, errors.New("host or ip is required")
	}
	var netType C.NetWork
	switch q.Network {
	case "tcp":
		netType = C.TCP
	case "udp":
		netType = C.UDP
	default:
		return Query{}, nil, fmt.Errorf("invalid network %q (want tcp or udp)", q.Network)
	}
	meta := &C.Metadata{
		Host:    q.Host,
		DstPort: q.Port,
		NetWork: netType,
	}
	if q.IP != "" {
		addr, err := netip.ParseAddr(q.IP)
		if err != nil {
			return Query{}, nil, fmt.Errorf("invalid ip %q: %w", q.IP, err)
		}
		meta.DstIP = addr
	}
	return q, meta, nil
}

func evalLocked(snap *Snapshot, q Query) (Result, error) {
	q, metadata, err := validateAndNormalizeQuery(q)
	if err != nil {
		return Result{Query: q}, err
	}

	if len(q.SelectOverrides) > 0 {
		restore, err := applySelectOverrides(snap, q.SelectOverrides)
		if err != nil {
			return Result{Query: q}, selectOverrideError{err: err}
		}
		defer restore()
	}

	res := Result{Query: q}

	switch snap.cfg.General.Mode {
	case tunnel.Direct:
		res.Matched = true
		res.Match = MatchInfo{Index: -1, Rule: "MODE,DIRECT", RuleType: "MODE", Target: "DIRECT"}
		res.TargetChain = []string{"DIRECT"}
		res.FinalOutbound = "DIRECT"
	case tunnel.Global:
		chain, final, _, err := unwrapTarget(snap, "GLOBAL", metadata)
		if err != nil {
			return Result{Query: q}, err
		}
		res.Matched = true
		res.Match = MatchInfo{Index: -1, Rule: "MODE,GLOBAL", RuleType: "MODE", Target: "GLOBAL"}
		res.TargetChain = chain
		res.FinalOutbound = final
	default:
		helper := newRuleMatchHelper(snap, metadata)
		for idx, rawRule := range snap.cfg.Rules {
			rule := unwrapRule(rawRule)
			if rule == nil {
				continue
			}
			matched, target := rule.Match(metadata, helper)
			if !matched {
				continue
			}
			chain, final, isPass, err := unwrapTarget(snap, target, metadata)
			if err != nil {
				return Result{Query: q}, err
			}
			if isPass {
				continue
			}
			if metadata.NetWork == C.UDP {
				if adapter, ok := snap.cfg.Proxies[target]; ok && !adapter.SupportUDP() {
					continue
				}
			}

			info := MatchInfo{
				Index:    idx,
				Rule:     snap.ruleText(idx, rule),
				RuleType: rule.RuleType().String(),
				Target:   target,
			}
			if rule.RuleType() == C.RuleSet {
				info.Provider = rule.Payload()
			}
			res.Matched = true
			res.Match = info
			res.TargetChain = chain
			res.FinalOutbound = final
			break
		}
		if !res.Matched {
			res.FinalOutbound = "DIRECT"
		}
	}

	if snap.cfg.DNS != nil && snap.cfg.DNS.Enable {
		// Keep capture bypass classification separate from resolver directMatch,
		// mirroring hub/executor/executor.go:268-346.
		ruleDirect := false
		if snap.cfg.DNS.CaptureBypassRules || snap.cfg.DNS.CaptureBypass != nil {
			res.DNSBypassEnabled = true
			if q.Host != "" {
				if snap.cfg.DNS.CaptureBypassRules {
					direct, decided := tunnel.MatchDomainDirect(q.Host)
					ruleDirect = direct
					if decided {
						res.DNSBypassDirect = direct
						res.DNSBypassDecided = true
					} else if snap.cfg.DNS.CaptureBypass != nil {
						res.DNSBypassDirect = snap.cfg.DNS.CaptureBypass.Match(&C.Metadata{Host: q.Host}, C.RuleMatchHelper{})
						res.DNSBypassDecided = true
					} else if bIdx, bRule, _ := findFirstDNSBypassBarrier(snap); bIdx >= 0 {
						res.DNSBypassBarrier = fmt.Sprintf("rule[%d]: %s", bIdx, bRule)
					}
				} else if snap.cfg.DNS.CaptureBypass != nil {
					res.DNSBypassDirect = snap.cfg.DNS.CaptureBypass.Match(&C.Metadata{Host: q.Host}, C.RuleMatchHelper{})
					res.DNSBypassDecided = true
				}
			}
		}
		if q.Host != "" {
			res.DNSPolicy, res.DNSServers = evalDNSPolicy(snap, q.Host, ruleDirect)
		}
	}
	return res, nil
}

func applySelectOverrides(snap *Snapshot, overrides map[string]string) (func(), error) {
	type saved struct {
		sel  *outboundgroup.Selector
		prev string
	}
	var restoreList []saved
	restore := func() {
		for _, item := range slices.Backward(restoreList) {
			item.sel.ForceSet(item.prev)
		}
	}
	committed := false
	defer func() {
		if !committed {
			restore()
		}
	}()

	for _, groupName := range slices.Sorted(maps.Keys(overrides)) {
		target := overrides[groupName]
		p, ok := snap.cfg.Proxies[groupName]
		if !ok {
			return nil, fmt.Errorf("unknown selector group %q", groupName)
		}
		sel, ok := p.Adapter().(*outboundgroup.Selector)
		if !ok {
			return nil, fmt.Errorf("proxy group %q is not a selector", groupName)
		}
		prev := sel.Now()
		if err := sel.Set(target); err != nil {
			return nil, fmt.Errorf("selector %q: %w", groupName, err)
		}
		restoreList = append(restoreList, saved{sel: sel, prev: prev})
	}
	committed = true
	return restore, nil
}

func newRuleMatchHelper(snap *Snapshot, metadata *C.Metadata) C.RuleMatchHelper {
	return C.RuleMatchHelper{
		CheckPassRule: func(adapterName string) bool {
			adapter, ok := snap.cfg.Proxies[adapterName]
			if !ok {
				return false
			}
			for hop := 0; hop < maxUnwrapHops && adapter != nil; hop++ {
				if adapter.Type() == C.PassRule {
					return true
				}
				next := adapter.Unwrap(metadata, false)
				if next == nil || next == adapter {
					return false
				}
				adapter = next
			}
			return false
		},
	}
}

func unwrapRule(r C.Rule) C.Rule {
	if rw, ok := r.(C.RuleWrapper); ok {
		if rw.IsDisabled() {
			return nil
		}
		return rw.Unwrap()
	}
	return r
}

func unwrapTarget(snap *Snapshot, target string, metadata *C.Metadata) (chain []string, final string, isPass bool, err error) {
	adapter, ok := snap.cfg.Proxies[target]
	if !ok {
		return []string{target}, target, false, nil
	}
	for hop := 0; hop < maxUnwrapHops && adapter != nil; hop++ {
		switch adapter.Type() {
		case C.Pass:
			return chain, "", true, nil
		case C.Rematch:
			return nil, "", false, fmt.Errorf("unsupported REMATCH adapter %q", adapter.Name())
		case C.Direct:
			chain = append(chain, adapter.Name())
			return chain, "DIRECT", false, nil
		case C.Reject, C.RejectDrop, C.PassRule:
			chain = append(chain, adapter.Name())
			return chain, adapter.Name(), false, nil
		case C.Compatible:
			chain = append(chain, "COMPATIBLE")
			return chain, "COMPATIBLE", false, nil
		}
		chain = append(chain, adapter.Name())
		next := adapter.Unwrap(metadata, false)
		if next == nil || next == adapter {
			return chain, adapter.Name(), false, nil
		}
		adapter = next
	}
	return nil, "", false, fmt.Errorf("proxy unwrap depth exceeded for %q", target)
}

func evalDNSPolicy(snap *Snapshot, host string, ruleDirect bool) (string, []string) {
	for _, p := range snap.dnsPolicies {
		if p.matcher != nil {
			if p.matcher.MatchDomain(host) {
				return p.label, slices.Clone(p.servers)
			}
			continue
		}
		if p.trie != nil {
			if rec := p.trie.Search(host); rec != nil {
				target := rec.Data()
				return target.label, slices.Clone(target.servers)
			}
		}
	}
	if snap.cfg.DNS.CaptureBypassRules && ruleDirect {
		if len(snap.cfg.DNS.DirectNameServer) > 0 {
			return "direct-nameserver", formatNameServers(snap.cfg.DNS.DirectNameServer)
		}
		if len(snap.cfg.DNS.ProxyServerNameserver) > 0 {
			return "proxy-server-nameserver", formatNameServers(snap.cfg.DNS.ProxyServerNameserver)
		}
	}
	return "default", formatNameServers(snap.cfg.DNS.NameServer)
}

func isDomainOnlyBypassRule(snap *Snapshot, rule C.Rule) (ok bool, behavior string) {
	switch rule.RuleType() {
	case C.Domain, C.DomainSuffix, C.DomainKeyword, C.DomainRegex, C.DomainWildcard, C.GEOSITE:
		return true, "domain"
	case C.RuleSet:
		rp := snap.cfg.RuleProviders[rule.Payload()]
		if rp == nil {
			return true, "missing"
		}
		if rp.Behavior() == P.Domain {
			return true, "domain"
		}
		return false, rp.Behavior().String()
	default:
		return false, rule.RuleType().String()
	}
}

func findFirstDNSBypassBarrier(snap *Snapshot) (int, string, string) {
	for idx, rawRule := range snap.cfg.Rules {
		rule := unwrapRule(rawRule)
		if rule == nil {
			continue
		}
		if ok, behavior := isDomainOnlyBypassRule(snap, rule); !ok {
			return idx, snap.ruleText(idx, rule), behavior
		}
	}
	return -1, "", ""
}

func normalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}
