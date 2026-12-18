package rulekit

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	P "github.com/metacubex/mihomo/constant/provider"
)

// DiffOptions configures semantic comparison between two snapshots.
type DiffOptions struct {
	ExtraQueries []string
	MaxSamples   int
}

// ConfigMetrics summarizes structural metrics for one configuration.
type ConfigMetrics struct {
	RuleCount          int    `json:"rule_count"`
	ProviderCount      int    `json:"provider_count"`
	DomainProviders    int    `json:"domain_providers"`
	IPCIDRProviders    int    `json:"ipcidr_providers"`
	ClassicalProviders int    `json:"classical_providers"`
	DNSBypassBarrier   string `json:"dns_bypass_barrier,omitempty"`
}

// TransitionBucket aggregates probes sharing the same (From -> To) state change.
type TransitionBucket struct {
	From    string   `json:"from"`
	To      string   `json:"to"`
	Count   int      `json:"count"`
	Samples []string `json:"samples"`
}

// DiffSlice holds transition counts and buckets for one probe scope.
type DiffSlice struct {
	TotalProbes      int                `json:"total_probes"`
	UnchangedProbes  int                `json:"unchanged_probes"`
	RouteChanges     []TransitionBucket `json:"route_changes,omitempty"`
	DNSBypassChanges []TransitionBucket `json:"dns_bypass_changes,omitempty"`
	DNSPolicyChanges []TransitionBucket `json:"dns_policy_changes,omitempty"`
}

// DiffReport summarizes behavioral differences between Config A and Config B.
type DiffReport struct {
	MetricsA         ConfigMetrics      `json:"metrics_a"`
	MetricsB         ConfigMetrics      `json:"metrics_b"`
	TotalProbes      int                `json:"total_probes"`
	UnchangedProbes  int                `json:"unchanged_probes"`
	RouteChanges     []TransitionBucket `json:"route_changes,omitempty"`
	DNSBypassChanges []TransitionBucket `json:"dns_bypass_changes,omitempty"`
	DNSPolicyChanges []TransitionBucket `json:"dns_policy_changes,omitempty"`
	BaselineDiff     *DiffSlice         `json:"baseline_diff,omitempty"`
}

const diffChunkSize = 4096

// Diff evaluates probes across snapA and snapB in bounded-memory chunks and reports behavioral differences.
func Diff(snapA, snapB *Snapshot, opts DiffOptions) DiffReport {
	if opts.MaxSamples <= 0 {
		opts.MaxSamples = 20
	}

	report := DiffReport{
		MetricsA: collectMetrics(snapA),
		MetricsB: collectMetrics(snapB),
	}

	probes, inBaseline := collectDiffProbes(snapA, snapB, opts.ExtraQueries)
	report.TotalProbes = len(probes)
	if len(probes) == 0 {
		return report
	}

	routeAgg := newBucketAgg(opts.MaxSamples)
	bypassAgg := newBucketAgg(opts.MaxSamples)
	dnsAgg := newBucketAgg(opts.MaxSamples)

	baseRouteAgg := newBucketAgg(opts.MaxSamples)
	baseBypassAgg := newBucketAgg(opts.MaxSamples)
	baseDNSAgg := newBucketAgg(opts.MaxSamples)
	baseTotal := 0
	baseUnchanged := 0

	for start := 0; start < len(probes); start += diffChunkSize {
		end := min(start+diffChunkSize, len(probes))
		chunk := probes[start:end]
		resA := EvalBatch(snapA, chunk)
		resB := EvalBatch(snapB, chunk)

		for j := range chunk {
			i := start + j
			a, b := resA[j], resB[j]
			label := probeLabel(chunk[j])
			isBase := inBaseline[i]
			if isBase {
				baseTotal++
			}
			changed := false

			routeA, routeB := formatRouteState(a), formatRouteState(b)
			if routeA != routeB {
				routeAgg.add(routeA, routeB, label)
				if isBase {
					baseRouteAgg.add(routeA, routeB, label)
				}
				changed = true
			}

			if a.DNSBypassEnabled || b.DNSBypassEnabled {
				bypassA, bypassB := formatBypassState(a), formatBypassState(b)
				if bypassA != bypassB {
					bypassAgg.add(bypassA, bypassB, label)
					if isBase {
						baseBypassAgg.add(bypassA, bypassB, label)
					}
					changed = true
				}
			}

			if chunk[j].Host != "" {
				dnsA, dnsB := formatDNSState(a), formatDNSState(b)
				if dnsA != dnsB {
					dnsAgg.add(dnsA, dnsB, label)
					if isBase {
						baseDNSAgg.add(dnsA, dnsB, label)
					}
					changed = true
				}
			}

			if !changed {
				report.UnchangedProbes++
				if isBase {
					baseUnchanged++
				}
			}
		}
	}

	report.RouteChanges = routeAgg.sorted()
	report.DNSBypassChanges = bypassAgg.sorted()
	report.DNSPolicyChanges = dnsAgg.sorted()
	if baseTotal > 0 {
		report.BaselineDiff = &DiffSlice{
			TotalProbes:      baseTotal,
			UnchangedProbes:  baseUnchanged,
			RouteChanges:     baseRouteAgg.sorted(),
			DNSBypassChanges: baseBypassAgg.sorted(),
			DNSPolicyChanges: baseDNSAgg.sorted(),
		}
	}
	return report
}

func collectMetrics(snap *Snapshot) ConfigMetrics {
	engineMu.Lock()
	defer engineMu.Unlock()
	installSnapshotLocked(snap)

	m := ConfigMetrics{
		RuleCount:     len(snap.Config.Rules),
		ProviderCount: len(snap.Providers),
	}
	for _, p := range snap.Providers {
		switch p.Behavior {
		case P.Domain:
			m.DomainProviders++
		case P.IPCIDR:
			m.IPCIDRProviders++
		case P.Classical:
			m.ClassicalProviders++
		}
	}
	if snap.Config.DNS != nil && snap.Config.DNS.CaptureBypassRules {
		if idx, rule, _ := findFirstDNSBypassBarrier(snap); idx >= 0 {
			m.DNSBypassBarrier = fmt.Sprintf("rule[%d]: %s", idx, rule)
		}
	}
	return m
}

func collectDiffProbes(snapA, snapB *Snapshot, extra []string) ([]Query, []bool) {
	hosts := map[string]bool{
		"rulekit-fallback.invalid": true,
	}
	ips := map[string]bool{
		"198.51.100.254": true,
	}

	addSnap := func(snap *Snapshot, baseline bool) {
		engineMu.Lock()
		installSnapshotLocked(snap)
		entries := buildAuditEntries(snap)
		engineMu.Unlock()

		for _, e := range entries {
			dps, ipsList := ruleProbes(e)
			for _, dp := range dps {
				for _, h := range dp.hosts {
					if h == "" {
						continue
					}
					if _, exists := hosts[h]; !exists || baseline {
						hosts[h] = hosts[h] || baseline
					}
				}
			}
			for _, ip := range ipsList {
				if ip.addr.IsValid() {
					s := ip.addr.String()
					if _, exists := ips[s]; !exists || baseline {
						ips[s] = ips[s] || baseline
					}
				}
			}
		}
	}
	addSnap(snapA, true)
	addSnap(snapB, false)

	for _, raw := range extra {
		s := strings.TrimSpace(raw)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if addr, err := netip.ParseAddr(s); err == nil {
			ips[addr.String()] = true
			continue
		}
		if prefix, err := netip.ParsePrefix(s); err == nil {
			ips[prefix.Addr().String()] = true
			continue
		}
		if h := normalizeHost(s); h != "" {
			hosts[h] = true
		}
	}

	hostList := make([]string, 0, len(hosts))
	for h := range hosts {
		hostList = append(hostList, h)
	}
	sort.Strings(hostList)

	ipList := make([]string, 0, len(ips))
	for ip := range ips {
		ipList = append(ipList, ip)
	}
	sort.Strings(ipList)

	queries := make([]Query, 0, len(hostList)+len(ipList))
	inBaseline := make([]bool, 0, len(hostList)+len(ipList))
	for _, h := range hostList {
		queries = append(queries, Query{Host: h})
		inBaseline = append(inBaseline, hosts[h])
	}
	for _, ip := range ipList {
		queries = append(queries, Query{IP: ip})
		inBaseline = append(inBaseline, ips[ip])
	}
	return queries, inBaseline
}

func probeLabel(q Query) string {
	if q.Host != "" {
		return q.Host
	}
	return q.IP
}

func formatRouteState(r Result) string {
	if !r.Matched {
		return "UNMATCHED [DIRECT]"
	}
	if r.FinalOutbound == "" || r.FinalOutbound == r.Match.Target {
		return r.Match.Target
	}
	return fmt.Sprintf("%s [%s]", r.Match.Target, r.FinalOutbound)
}

func formatBypassState(r Result) string {
	if !r.DNSBypassEnabled {
		return "disabled"
	}
	if !r.DNSBypassDecided {
		if r.DNSBypassBarrier != "" {
			return "undecided (" + r.DNSBypassBarrier + ")"
		}
		return "undecided"
	}
	if r.DNSBypassDirect {
		return "direct"
	}
	return "capture"
}

func formatDNSState(r Result) string {
	if r.DNSPolicy == "" && len(r.DNSServers) == 0 {
		return "none"
	}
	return fmt.Sprintf("%s (%s)", r.DNSPolicy, strings.Join(r.DNSServers, ","))
}

type transitionKey struct {
	from string
	to   string
}

type bucketAgg struct {
	maxSamples int
	buckets    map[transitionKey]*TransitionBucket
}

func newBucketAgg(maxSamples int) *bucketAgg {
	return &bucketAgg{
		maxSamples: maxSamples,
		buckets:    make(map[transitionKey]*TransitionBucket),
	}
}

func (a *bucketAgg) add(from, to, sample string) {
	k := transitionKey{from: from, to: to}
	b, ok := a.buckets[k]
	if !ok {
		b = &TransitionBucket{From: from, To: to}
		a.buckets[k] = b
	}
	b.Count++
	if len(b.Samples) < a.maxSamples {
		b.Samples = append(b.Samples, sample)
	}
}

func (a *bucketAgg) sorted() []TransitionBucket {
	if len(a.buckets) == 0 {
		return nil
	}
	out := make([]TransitionBucket, 0, len(a.buckets))
	for _, b := range a.buckets {
		out = append(out, *b)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		if out[i].From != out[j].From {
			return out[i].From < out[j].From
		}
		return out[i].To < out[j].To
	})
	return out
}
