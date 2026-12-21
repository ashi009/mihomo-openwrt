package rulekit

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/metacubex/mihomo/adapter/outboundgroup"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/tunnel"
	"gopkg.in/yaml.v3"
)

// Query describes one packet/domain evaluation input for (*Snapshot).Eval.
type Query struct {
	Host            string            `json:"host"`
	IP              string            `json:"ip,omitempty"`
	Port            uint16            `json:"port,omitempty"`
	Network         string            `json:"network,omitempty"`
	AllMatches      bool              `json:"-"`
	SelectOverrides map[string]string `json:"select_overrides,omitempty"`
}

// MatchInfo describes one rule that matched a query.
type MatchInfo struct {
	Index    int    `json:"index"`
	Rule     string `json:"rule"`
	RuleType string `json:"rule_type"`
	Provider string `json:"provider,omitempty"`
	Entry    string `json:"entry,omitempty"`
	Target   string `json:"target"`
}

// Result captures routing, DNS bypass, and DNS policy outcomes from mihomo.
type Result struct {
	Query            Query       `json:"query"`
	Matched          bool        `json:"matched"`
	Match            MatchInfo   `json:"match,omitempty"`
	TargetChain      []string    `json:"target_chain,omitempty"`
	FinalOutbound    string      `json:"final_outbound,omitempty"`
	AllMatches       []MatchInfo `json:"all_matches,omitempty"`
	DNSBypassEnabled bool        `json:"dns_bypass_enabled"`
	DNSBypassDirect  bool        `json:"dns_bypass_direct"`
	DNSBypassDecided bool        `json:"dns_bypass_decided"`
	DNSBypassBarrier string      `json:"dns_bypass_barrier,omitempty"`
	DNSPolicy        string      `json:"dns_policy,omitempty"`
	DNSServers       []string    `json:"dns_servers,omitempty"`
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
	return e.Target == "" && e.Final == "" && e.Provider == "" &&
		e.DNSBypassDirect == nil && e.DNSBypassDecided == nil && e.DNSPolicy == ""
}

// Assertion is one executable check expanded from intents.yaml.
type Assertion struct {
	Name    string            `json:"name"`
	Intent  string            `json:"intent"`
	Host    string            `json:"host,omitempty"`
	IP      string            `json:"ip,omitempty"`
	Port    uint16            `json:"port,omitempty"`
	Network string            `json:"network,omitempty"`
	Select  map[string]string `json:"select,omitempty"`
	Expect  Expectation       `json:"expect"`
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

// CheckReport combines deterministic rule auditing with intent assertion results.
type CheckReport struct {
	Audit    AuditReport        `json:"audit"`
	Total    int                `json:"total"`
	Passed   int                `json:"passed"`
	Failed   int                `json:"failed"`
	Failures []AssertionFailure `json:"failures,omitempty"`
}

type intentCaseSpec struct {
	Name    string            `yaml:"name,omitempty"`
	Host    string            `yaml:"host,omitempty"`
	IP      string            `yaml:"ip,omitempty"`
	Port    uint16            `yaml:"port,omitempty"`
	Network string            `yaml:"network,omitempty"`
	Select  map[string]string `yaml:"select,omitempty"`
	Expect  Expectation       `yaml:"expect"`
}

type intentEntrySpec struct {
	Goal   string           `yaml:"goal"`
	Expect *Expectation     `yaml:"expect,omitempty"`
	Hosts  []string         `yaml:"hosts,omitempty"`
	Cases  []intentCaseSpec `yaml:"cases,omitempty"`
}

// ParseIntents strictly decodes an executable intents.yaml map:
//
//	<intent-id>:
//	  goal: ...
//	  expect: { ... }     # optional default for hosts[]
//	  hosts: [ ... ]      # shorthand probes sharing expect
//	  cases: [ ... ]      # explicit probes with host/ip/port/network/select/expect
func ParseIntents(buf []byte) ([]Assertion, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(buf, &doc); err != nil {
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

	var out []Assertion
	seenIntents := make(map[string]struct{}, len(root.Content)/2)
	seenNames := make(map[string]struct{})

	for i := 0; i+1 < len(root.Content); i += 2 {
		keyNode := root.Content[i]
		valNode := root.Content[i+1]
		id := strings.TrimSpace(keyNode.Value)
		if id == "" {
			return nil, fmt.Errorf("intent at line %d has empty id", keyNode.Line)
		}
		if _, dup := seenIntents[id]; dup {
			return nil, fmt.Errorf("duplicate intent id %q", id)
		}
		seenIntents[id] = struct{}{}

		rawVal, err := yaml.Marshal(valNode)
		if err != nil {
			return nil, fmt.Errorf("intent %q: %w", id, err)
		}
		var spec intentEntrySpec
		dec := yaml.NewDecoder(bytes.NewReader(rawVal))
		dec.KnownFields(true)
		if err := dec.Decode(&spec); err != nil {
			return nil, fmt.Errorf("intent %q: %w", id, err)
		}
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
				Host:   host,
				Expect: *spec.Expect,
			}
			if _, dup := seenNames[a.Name]; dup {
				return nil, fmt.Errorf("duplicate assertion name %q", a.Name)
			}
			seenNames[a.Name] = struct{}{}
			out = append(out, a)
		}
		for idx, c := range spec.Cases {
			host := strings.TrimSpace(c.Host)
			ip := strings.TrimSpace(c.IP)
			if host == "" && ip == "" {
				return nil, fmt.Errorf("intent %q case[%d]: host or ip is required", id, idx)
			}
			if ip != "" {
				if _, err := netip.ParseAddr(ip); err != nil {
					return nil, fmt.Errorf("intent %q case[%d]: invalid ip %q: %w", id, idx, ip, err)
				}
			}
			if c.Network != "" && !strings.EqualFold(c.Network, "tcp") && !strings.EqualFold(c.Network, "udp") {
				return nil, fmt.Errorf("intent %q case[%d]: invalid network %q (want tcp or udp)", id, idx, c.Network)
			}
			if c.Expect.empty() {
				return nil, fmt.Errorf("intent %q case[%d]: at least one expect field is required", id, idx)
			}
			name := strings.TrimSpace(c.Name)
			if name == "" {
				target := host
				if target == "" {
					target = ip
				}
				name = fmt.Sprintf("%s/%s#%d", id, target, idx)
			}
			if _, dup := seenNames[name]; dup {
				return nil, fmt.Errorf("duplicate assertion name %q", name)
			}
			seenNames[name] = struct{}{}
			out = append(out, Assertion{
				Name:    name,
				Intent:  id,
				Host:    host,
				IP:      ip,
				Port:    c.Port,
				Network: c.Network,
				Select:  c.Select,
				Expect:  c.Expect,
			})
		}
	}

	return out, nil
}

// Eval evaluates one query against s using mihomo's real matchers under engineMu.
func (s *Snapshot) Eval(q Query) (Result, error) {
	engineMu.Lock()
	defer engineMu.Unlock()
	installSnapshotLocked(s)
	return evalLocked(s, q, true)
}

// Check audits s and verifies every assertion in cases under a single pinned Snapshot lock.
func (s *Snapshot) Check(cases []Assertion, opts AuditOptions) (CheckReport, error) {
	engineMu.Lock()
	defer engineMu.Unlock()
	installSnapshotLocked(s)

	report := CheckReport{
		Audit: auditLocked(s, opts),
		Total: len(cases),
	}
	for _, c := range cases {
		res, err := evalLocked(s, Query{
			Host:            c.Host,
			IP:              c.IP,
			Port:            c.Port,
			Network:         c.Network,
			SelectOverrides: c.Select,
		}, true)
		var caseFailures []AssertionFailure
		if err != nil {
			caseFailures = []AssertionFailure{{
				Name:   c.Name,
				Intent: c.Intent,
				Target: queryLabel(c),
				Field:  "select",
				Want:   "valid selector override",
				Got:    err.Error(),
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

func queryLabel(c Assertion) string {
	if c.Host != "" {
		return c.Host
	}
	return c.IP
}

func checkAssertion(c Assertion, res Result) []AssertionFailure {
	target := queryLabel(c)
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
		add("dns_bypass_direct", fmt.Sprintf("%t", *e.DNSBypassDirect), fmt.Sprintf("%t", res.DNSBypassDirect))
	}
	if e.DNSBypassDecided != nil && res.DNSBypassDecided != *e.DNSBypassDecided {
		add("dns_bypass_decided", fmt.Sprintf("%t", *e.DNSBypassDecided), fmt.Sprintf("%t", res.DNSBypassDecided))
	}
	if e.DNSPolicy != "" && res.DNSPolicy != e.DNSPolicy {
		add("dns_policy", e.DNSPolicy, res.DNSPolicy)
	}
	return failures
}

func evalLocked(snap *Snapshot, q Query, resolveEntry bool) (Result, error) {
	host := normalizeHost(q.Host)
	q.Host = host
	if q.Network == "" {
		q.Network = "tcp"
	}

	if len(q.SelectOverrides) > 0 {
		restore, err := applySelectOverrides(snap, q.SelectOverrides)
		if err != nil {
			return Result{Query: q}, err
		}
		defer restore()
	}

	metadata := buildMetadata(host, q.IP, q.Port, q.Network)
	res := Result{Query: q}

	switch snap.cfg.General.Mode {
	case tunnel.Direct:
		res.Matched = true
		res.Match = MatchInfo{Index: -1, Rule: "MODE,DIRECT", RuleType: "MODE", Target: "DIRECT"}
		res.TargetChain = []string{"DIRECT"}
		res.FinalOutbound = "DIRECT"
	case tunnel.Global:
		chain, final, _ := unwrapTarget(snap, "GLOBAL", metadata)
		res.Matched = true
		res.Match = MatchInfo{Index: -1, Rule: "MODE,GLOBAL", RuleType: "MODE", Target: "GLOBAL"}
		res.TargetChain = chain
		res.FinalOutbound = final
	default:
		helper := C.RuleMatchHelper{}
		for idx, rawRule := range snap.cfg.Rules {
			rule := unwrapRule(rawRule)
			if rule == nil {
				continue
			}
			matched, adaName := rule.Match(metadata, helper)
			if !matched {
				continue
			}
			chain, final, isPass := unwrapTarget(snap, adaName, metadata)
			if isPass {
				continue
			}
			if metadata.NetWork == C.UDP {
				if adapter, ok := snap.cfg.Proxies[adaName]; ok && !adapter.SupportUDP() {
					continue
				}
			}

			info := MatchInfo{
				Index:    idx,
				Rule:     formatRule(rule),
				RuleType: rule.RuleType().String(),
				Target:   adaName,
			}
			if rule.RuleType() == C.RuleSet {
				info.Provider = rule.Payload()
				if resolveEntry {
					info.Entry = findProviderMatchEntry(snap.providers[info.Provider], metadata)
				}
			}

			if !res.Matched {
				res.Matched = true
				res.Match = info
				res.TargetChain = chain
				res.FinalOutbound = final
				if !q.AllMatches {
					break
				}
			}
			if q.AllMatches {
				res.AllMatches = append(res.AllMatches, info)
			}
		}
		if !res.Matched {
			res.FinalOutbound = "DIRECT"
		}
	}

	if snap.cfg.DNS != nil && snap.cfg.DNS.CaptureBypassRules {
		res.DNSBypassEnabled = true
		if host != "" {
			res.DNSBypassDirect, res.DNSBypassDecided = tunnel.MatchDomainDirect(host)
			if !res.DNSBypassDecided && snap.cfg.DNS.CaptureBypass != nil {
				if snap.cfg.DNS.CaptureBypass.Match(&C.Metadata{Host: host}, C.RuleMatchHelper{}) {
					res.DNSBypassDirect = true
					res.DNSBypassDecided = true
				}
			}
			if !res.DNSBypassDecided {
				if bIdx, bRule, _ := findFirstDNSBypassBarrier(snap); bIdx >= 0 {
					res.DNSBypassBarrier = fmt.Sprintf("rule[%d]: %s", bIdx, bRule)
				}
			}
		}
	}

	if host != "" {
		res.DNSPolicy, res.DNSServers = evalDNSPolicy(snap, host, res.DNSBypassDirect)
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
		for i := len(restoreList) - 1; i >= 0; i-- {
			restoreList[i].sel.ForceSet(restoreList[i].prev)
		}
	}
	for groupName, target := range overrides {
		p, ok := snap.cfg.Proxies[groupName]
		if !ok {
			restore()
			return nil, fmt.Errorf("unknown selector group %q", groupName)
		}
		sel, ok := p.Adapter().(*outboundgroup.Selector)
		if !ok {
			restore()
			return nil, fmt.Errorf("proxy group %q is not a selector", groupName)
		}
		prev := sel.Now()
		if err := sel.Set(target); err != nil {
			restore()
			return nil, fmt.Errorf("selector %q: %w", groupName, err)
		}
		restoreList = append(restoreList, saved{sel: sel, prev: prev})
	}
	return restore, nil
}

func buildMetadata(host, ipStr string, port uint16, network string) *C.Metadata {
	netType := C.TCP
	if strings.EqualFold(network, "udp") {
		netType = C.UDP
	}
	meta := &C.Metadata{
		Host:    host,
		DstPort: port,
		NetWork: netType,
	}
	if ipStr != "" {
		if addr, err := netip.ParseAddr(ipStr); err == nil {
			meta.DstIP = addr
		}
	}
	return meta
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

func unwrapTarget(snap *Snapshot, target string, metadata *C.Metadata) (chain []string, final string, isPass bool) {
	adapter, ok := snap.cfg.Proxies[target]
	if !ok {
		return []string{target}, target, false
	}
	var lastConcrete string
	for hop := 0; hop < 16 && adapter != nil; hop++ {
		switch adapter.Type() {
		case C.Pass, C.PassRule:
			return chain, "", true
		case C.Direct:
			chain = append(chain, adapter.Name())
			return chain, "DIRECT", false
		case C.Reject, C.RejectDrop:
			chain = append(chain, adapter.Name())
			return chain, adapter.Name(), false
		case C.Compatible:
			chain = append(chain, "COMPATIBLE")
			return chain, "COMPATIBLE", false
		}
		chain = append(chain, adapter.Name())
		lastConcrete = adapter.Name()
		next := adapter.Unwrap(metadata, false)
		if next == nil || next == adapter {
			return chain, adapter.Name(), false
		}
		adapter = next
	}
	if lastConcrete != "" {
		return chain, lastConcrete, false
	}
	return chain, target, false
}

func findProviderMatchEntry(meta *providerMeta, metadata *C.Metadata) string {
	if meta == nil {
		return ""
	}
	switch meta.behavior {
	case P.Classical:
		helper := C.RuleMatchHelper{}
		for _, ce := range meta.classicalRules {
			if matched, _ := ce.rule.Match(metadata, helper); matched {
				return ce.raw
			}
		}
	case P.IPCIDR:
		if metadata.DstIP.IsValid() {
			for _, p := range meta.ipCIDREntries {
				if p.Contains(metadata.DstIP.WithZone("")) {
					return p.String()
				}
			}
		}
	case P.Domain:
		host := metadata.RuleHost()
		if host != "" {
			for _, entry := range meta.domainEntries {
				if domainEntryMatchesHost(entry, host) {
					return entry
				}
			}
		}
	}
	return ""
}

func domainEntryMatchesHost(entry, host string) bool {
	if strings.HasPrefix(entry, "+.") {
		base := entry[2:]
		return host == base || strings.HasSuffix(host, "."+base)
	}
	if strings.HasPrefix(entry, ".") {
		return strings.HasSuffix(host, entry)
	}
	if !strings.Contains(entry, "*") {
		return host == entry
	}
	ep := strings.Split(entry, ".")
	hp := strings.Split(host, ".")
	if len(ep) != len(hp) {
		return false
	}
	for i := range ep {
		if ep[i] != "*" && ep[i] != hp[i] {
			return false
		}
	}
	return true
}

func evalDNSPolicy(snap *Snapshot, host string, dnsBypassDirect bool) (string, []string) {
	for _, p := range snap.dnsPolicies {
		if p.matcher != nil {
			if p.matcher.MatchDomain(host) {
				return p.label, append([]string(nil), p.servers...)
			}
			continue
		}
		if p.trie != nil {
			if rec := p.trie.Search(host); rec != nil {
				target := rec.Data()
				return target.label, append([]string(nil), target.servers...)
			}
		}
	}
	if snap.cfg.DNS != nil && snap.cfg.DNS.CaptureBypassRules && dnsBypassDirect {
		if len(snap.cfg.DNS.DirectNameServer) > 0 {
			return "direct-nameserver", formatNameServers(snap.cfg.DNS.DirectNameServer)
		}
		if len(snap.cfg.DNS.ProxyServerNameserver) > 0 {
			return "proxy-server-nameserver", formatNameServers(snap.cfg.DNS.ProxyServerNameserver)
		}
	}
	if snap.cfg.DNS != nil {
		return "default", formatNameServers(snap.cfg.DNS.NameServer)
	}
	return "", nil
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
			return idx, formatRule(rule), behavior
		}
	}
	return -1, "", ""
}

func formatRule(r C.Rule) string {
	if r.Payload() != "" {
		return fmt.Sprintf("%s,%s,%s", ruleTypeLabel(r.RuleType()), r.Payload(), r.Adapter())
	}
	return fmt.Sprintf("%s,%s", ruleTypeLabel(r.RuleType()), r.Adapter())
}

func ruleTypeLabel(rt C.RuleType) string {
	switch rt {
	case C.Domain:
		return "DOMAIN"
	case C.DomainSuffix:
		return "DOMAIN-SUFFIX"
	case C.DomainKeyword:
		return "DOMAIN-KEYWORD"
	case C.DomainRegex:
		return "DOMAIN-REGEX"
	case C.DomainWildcard:
		return "DOMAIN-WILDCARD"
	case C.GEOSITE:
		return "GEOSITE"
	case C.GEOIP:
		return "GEOIP"
	case C.SrcGEOIP:
		return "SRC-GEOIP"
	case C.IPASN:
		return "IP-ASN"
	case C.SrcIPASN:
		return "SRC-IP-ASN"
	case C.IPCIDR:
		return "IP-CIDR"
	case C.SrcIPCIDR:
		return "SRC-IP-CIDR"
	case C.RuleSet:
		return "RULE-SET"
	case C.MATCH:
		return "MATCH"
	default:
		return strings.ToUpper(rt.String())
	}
}

func normalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}
