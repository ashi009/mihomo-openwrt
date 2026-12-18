package rulekit

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"strings"
	"sync"

	"github.com/metacubex/mihomo/adapter/outboundgroup"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/tunnel"
	"gopkg.in/yaml.v3"
)

// Query describes one packet/domain evaluation input for Eval.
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

// Assertion defines an intent expectation verified against Eval.
type Assertion struct {
	Name                   string            `yaml:"name" json:"name"`
	Intent                 string            `yaml:"intent,omitempty" json:"intent,omitempty"`
	Host                   string            `yaml:"host" json:"host"`
	IP                     string            `yaml:"ip,omitempty" json:"ip,omitempty"`
	Port                   uint16            `yaml:"port,omitempty" json:"port,omitempty"`
	Network                string            `yaml:"network,omitempty" json:"network,omitempty"`
	Select                 map[string]string `yaml:"select,omitempty" json:"select,omitempty"`
	ExpectTarget           string            `yaml:"expect_target,omitempty" json:"expect_target,omitempty"`
	ExpectFinal            string            `yaml:"expect_final,omitempty" json:"expect_final,omitempty"`
	ExpectProvider         string            `yaml:"expect_provider,omitempty" json:"expect_provider,omitempty"`
	ExpectDNSBypassDirect  *bool             `yaml:"expect_dns_bypass_direct,omitempty" json:"expect_dns_bypass_direct,omitempty"`
	ExpectDNSBypassDecided *bool             `yaml:"expect_dns_bypass_decided,omitempty" json:"expect_dns_bypass_decided,omitempty"`
	ExpectDNSPolicy        string            `yaml:"expect_dns_policy,omitempty" json:"expect_dns_policy,omitempty"`
}

// IntentSpec declares one high-level routing intent and its example probes.
type IntentSpec struct {
	ID          string   `yaml:"id" json:"id"`
	Goal        string   `yaml:"goal" json:"goal"`
	Constraints []string `yaml:"constraints,omitempty" json:"constraints,omitempty"`
	Examples    []string `yaml:"examples,omitempty" json:"examples,omitempty"`
}

// AssertionFailure describes one failed expectation from Verify.
type AssertionFailure struct {
	Name  string `json:"name"`
	Host  string `json:"host"`
	Field string `json:"field"`
	Want  string `json:"want"`
	Got   string `json:"got"`
}

// ParseAssertions strictly decodes assertion cases from YAML (either a list or {cases: [...]}).
func ParseAssertions(buf []byte) ([]Assertion, error) {
	var node yaml.Node
	if err := yaml.Unmarshal(buf, &node); err != nil {
		return nil, err
	}
	if node.Kind == 0 || len(node.Content) == 0 {
		return nil, errors.New("assertions YAML is empty")
	}

	root := node.Content[0]
	var cases []Assertion
	dec := yaml.NewDecoder(bytes.NewReader(buf))
	dec.KnownFields(true)
	switch root.Kind {
	case yaml.SequenceNode:
		if err := dec.Decode(&cases); err != nil {
			return nil, err
		}
	case yaml.MappingNode:
		var wrapped struct {
			Cases []Assertion `yaml:"cases"`
		}
		if err := dec.Decode(&wrapped); err != nil {
			return nil, err
		}
		cases = wrapped.Cases
	default:
		return nil, errors.New("assertions YAML must be a list or {cases: [...]}")
	}

	if len(cases) == 0 {
		return nil, errors.New("assertions YAML defines no cases")
	}
	seenNames := make(map[string]struct{}, len(cases))
	for i, c := range cases {
		if strings.TrimSpace(c.Host) == "" && strings.TrimSpace(c.IP) == "" {
			return nil, fmt.Errorf("assertion[%d] (%q): host or ip is required", i, c.Name)
		}
		if c.IP != "" {
			if _, err := netip.ParseAddr(c.IP); err != nil {
				return nil, fmt.Errorf("assertion[%d] (%q): invalid ip %q: %w", i, c.Name, c.IP, err)
			}
		}
		if c.Network != "" && !strings.EqualFold(c.Network, "tcp") && !strings.EqualFold(c.Network, "udp") {
			return nil, fmt.Errorf("assertion[%d] (%q): invalid network %q (want tcp or udp)", i, c.Name, c.Network)
		}
		hasExpect := c.ExpectTarget != "" || c.ExpectFinal != "" || c.ExpectProvider != "" ||
			c.ExpectDNSBypassDirect != nil || c.ExpectDNSBypassDecided != nil || c.ExpectDNSPolicy != ""
		if !hasExpect {
			return nil, fmt.Errorf("assertion[%d] (%q): at least one expect_* field is required", i, c.Name)
		}
		if c.Name != "" {
			if _, dup := seenNames[c.Name]; dup {
				return nil, fmt.Errorf("duplicate assertion name %q", c.Name)
			}
			seenNames[c.Name] = struct{}{}
		}
	}
	return cases, nil
}

// ParseIntents strictly decodes high-level routing intents from YAML.
func ParseIntents(buf []byte) ([]IntentSpec, error) {
	dec := yaml.NewDecoder(bytes.NewReader(buf))
	dec.KnownFields(true)
	var intents []IntentSpec
	if err := dec.Decode(&intents); err != nil {
		return nil, err
	}
	if len(intents) == 0 {
		return nil, errors.New("intents YAML defines no intents")
	}
	seenIDs := make(map[string]struct{}, len(intents))
	for i, in := range intents {
		if strings.TrimSpace(in.ID) == "" {
			return nil, fmt.Errorf("intent[%d] missing id", i)
		}
		if _, dup := seenIDs[in.ID]; dup {
			return nil, fmt.Errorf("duplicate intent id %q", in.ID)
		}
		seenIDs[in.ID] = struct{}{}
		if strings.TrimSpace(in.Goal) == "" {
			return nil, fmt.Errorf("intent %q missing goal", in.ID)
		}
	}
	return intents, nil
}

// VerifyIntentCoverage checks that declared intents and examples are covered by assertions.
func VerifyIntentCoverage(intents []IntentSpec, cases []Assertion) []string {
	intentIDs := make(map[string]struct{}, len(intents))
	for _, in := range intents {
		intentIDs[in.ID] = struct{}{}
	}
	coveredIntents := make(map[string]bool, len(intents))
	coveredHosts := make(map[string]bool, len(cases))

	var problems []string
	for _, c := range cases {
		name := c.Name
		if name == "" {
			name = c.Host
			if name == "" {
				name = c.IP
			}
		}
		if c.Intent != "" {
			if _, ok := intentIDs[c.Intent]; !ok {
				problems = append(problems, fmt.Sprintf("assertion %q references unknown intent %q", name, c.Intent))
			} else {
				coveredIntents[c.Intent] = true
			}
		}
		if h := normalizeHost(c.Host); h != "" {
			coveredHosts[h] = true
		}
	}
	for _, in := range intents {
		if !coveredIntents[in.ID] {
			problems = append(problems, fmt.Sprintf("intent %q has no assertion referencing it", in.ID))
		}
		for _, ex := range in.Examples {
			if h := normalizeHost(ex); h != "" && !coveredHosts[h] {
				problems = append(problems, fmt.Sprintf("intent %q example %q is not covered by assertions", in.ID, ex))
			}
		}
	}
	return problems
}

// Eval evaluates a single query against snap using mihomo's real matchers.
func Eval(snap *Snapshot, q Query) Result {
	res, _ := EvalChecked(snap, q)
	return res
}

// EvalChecked evaluates a single query against snap and validates selector overrides.
func EvalChecked(snap *Snapshot, q Query) (Result, error) {
	engineMu.Lock()
	defer engineMu.Unlock()
	installSnapshotLocked(snap)
	return evalLocked(snap, q, true)
}

// EvalBatch evaluates queries under one pinned tunnel snapshot installation.
func EvalBatch(snap *Snapshot, queries []Query) []Result {
	engineMu.Lock()
	defer engineMu.Unlock()
	installSnapshotLocked(snap)
	out := make([]Result, len(queries))
	if canParallelEvalBatch(queries) {
		workers := min(runtime.GOMAXPROCS(0), len(queries))
		if workers > 1 {
			var wg sync.WaitGroup
			chunk := (len(queries) + workers - 1) / workers
			for w := 0; w < workers; w++ {
				start := w * chunk
				if start >= len(queries) {
					break
				}
				end := min(start+chunk, len(queries))
				wg.Add(1)
				go func(s, e int) {
					defer wg.Done()
					for i := s; i < e; i++ {
						out[i], _ = evalLocked(snap, queries[i], false)
					}
				}(start, end)
			}
			wg.Wait()
			return out
		}
	}
	for i, q := range queries {
		out[i], _ = evalLocked(snap, q, false)
	}
	return out
}

func canParallelEvalBatch(queries []Query) bool {
	if len(queries) < 256 {
		return false
	}
	for _, q := range queries {
		if len(q.SelectOverrides) > 0 {
			return false
		}
	}
	return true
}

// Verify runs assertions against snap and returns all field mismatches.
func Verify(snap *Snapshot, cases []Assertion) []AssertionFailure {
	_, _, failures := VerifyCases(snap, cases)
	return failures
}

// VerifyCases runs assertions against snap and returns passed/failed case counts plus all field mismatches.
func VerifyCases(snap *Snapshot, cases []Assertion) (passed, failed int, failures []AssertionFailure) {
	engineMu.Lock()
	defer engineMu.Unlock()
	installSnapshotLocked(snap)

	for _, c := range cases {
		name := c.Name
		if name == "" {
			name = c.Host
			if name == "" {
				name = c.IP
			}
		}
		res, err := evalLocked(snap, Query{
			Host:            c.Host,
			IP:              c.IP,
			Port:            c.Port,
			Network:         c.Network,
			SelectOverrides: c.Select,
		}, true)
		var caseFailures []AssertionFailure
		if err != nil {
			caseFailures = []AssertionFailure{{
				Name: name, Host: c.Host, Field: "select", Want: "valid selector override", Got: err.Error(),
			}}
		} else {
			caseFailures = checkAssertion(c, res)
		}
		if len(caseFailures) > 0 {
			failed++
			failures = append(failures, caseFailures...)
		} else {
			passed++
		}
	}
	return passed, failed, failures
}

func checkAssertion(c Assertion, res Result) []AssertionFailure {
	name := c.Name
	if name == "" {
		name = c.Host
	}
	var failures []AssertionFailure
	if c.ExpectTarget != "" && res.Match.Target != c.ExpectTarget {
		failures = append(failures, AssertionFailure{
			Name: name, Host: c.Host, Field: "target", Want: c.ExpectTarget, Got: res.Match.Target,
		})
	}
	if c.ExpectFinal != "" && res.FinalOutbound != c.ExpectFinal {
		failures = append(failures, AssertionFailure{
			Name: name, Host: c.Host, Field: "final_outbound", Want: c.ExpectFinal, Got: res.FinalOutbound,
		})
	}
	if c.ExpectProvider != "" && res.Match.Provider != c.ExpectProvider {
		failures = append(failures, AssertionFailure{
			Name: name, Host: c.Host, Field: "provider", Want: c.ExpectProvider, Got: res.Match.Provider,
		})
	}
	if c.ExpectDNSBypassDirect != nil && res.DNSBypassDirect != *c.ExpectDNSBypassDirect {
		failures = append(failures, AssertionFailure{
			Name: name, Host: c.Host, Field: "dns_bypass_direct",
			Want: fmt.Sprintf("%t", *c.ExpectDNSBypassDirect),
			Got:  fmt.Sprintf("%t", res.DNSBypassDirect),
		})
	}
	if c.ExpectDNSBypassDecided != nil && res.DNSBypassDecided != *c.ExpectDNSBypassDecided {
		failures = append(failures, AssertionFailure{
			Name: name, Host: c.Host, Field: "dns_bypass_decided",
			Want: fmt.Sprintf("%t", *c.ExpectDNSBypassDecided),
			Got:  fmt.Sprintf("%t", res.DNSBypassDecided),
		})
	}
	if c.ExpectDNSPolicy != "" && res.DNSPolicy != c.ExpectDNSPolicy {
		failures = append(failures, AssertionFailure{
			Name: name, Host: c.Host, Field: "dns_policy", Want: c.ExpectDNSPolicy, Got: res.DNSPolicy,
		})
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

	switch snap.Config.General.Mode {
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
		for idx, rawRule := range snap.Config.Rules {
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
				if adapter, ok := snap.Config.Proxies[adaName]; ok && !adapter.SupportUDP() {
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
					info.Entry = findProviderMatchEntry(snap.Providers[info.Provider], metadata)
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

	if snap.Config.DNS != nil && snap.Config.DNS.CaptureBypassRules {
		res.DNSBypassEnabled = true
		if host != "" {
			res.DNSBypassDirect, res.DNSBypassDecided = tunnel.MatchDomainDirect(host)
			if !res.DNSBypassDecided && snap.Config.DNS.CaptureBypass != nil {
				if snap.Config.DNS.CaptureBypass.Match(&C.Metadata{Host: host}, C.RuleMatchHelper{}) {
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
		p, ok := snap.Config.Proxies[groupName]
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
	adapter, ok := snap.Config.Proxies[target]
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

func findProviderMatchEntry(meta *ProviderMeta, metadata *C.Metadata) string {
	if meta == nil {
		return ""
	}
	switch meta.Behavior {
	case P.Classical:
		helper := C.RuleMatchHelper{}
		for _, ce := range meta.ClassicalRules {
			if matched, _ := ce.Rule.Match(metadata, helper); matched {
				return ce.Raw
			}
		}
	case P.IPCIDR:
		if metadata.DstIP.IsValid() {
			for _, p := range meta.IPCidrEntries {
				if p.Contains(metadata.DstIP.WithZone("")) {
					return p.String()
				}
			}
		}
	case P.Domain:
		host := metadata.RuleHost()
		if host != "" {
			// Match longest-or-first entry using simple domain pattern check.
			for _, entry := range meta.DomainEntries {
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
	// Wildcard labels (e.g. *.example.com)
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
	if snap.Config.DNS != nil && snap.Config.DNS.CaptureBypassRules && dnsBypassDirect {
		if len(snap.Config.DNS.DirectNameServer) > 0 {
			return "direct-nameserver", formatNameServers(snap.Config.DNS.DirectNameServer)
		}
		if len(snap.Config.DNS.ProxyServerNameserver) > 0 {
			return "proxy-server-nameserver", formatNameServers(snap.Config.DNS.ProxyServerNameserver)
		}
	}
	if snap.Config.DNS != nil {
		return "default", formatNameServers(snap.Config.DNS.NameServer)
	}
	return "", nil
}

func isDomainOnlyBypassRule(snap *Snapshot, rule C.Rule) (ok bool, behavior string) {
	switch rule.RuleType() {
	case C.Domain, C.DomainSuffix, C.DomainKeyword, C.DomainRegex, C.DomainWildcard, C.GEOSITE:
		return true, "domain"
	case C.RuleSet:
		rp := snap.Config.RuleProviders[rule.Payload()]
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
	for idx, rawRule := range snap.Config.Rules {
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
