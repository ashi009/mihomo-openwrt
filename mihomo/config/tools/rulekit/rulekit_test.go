package rulekit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadOverrideStrictAndImmutableSnapshot(t *testing.T) {
	dir := t.TempDir()
	rulesDir := filepath.Join(dir, "rules")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	domainFile := filepath.Join(rulesDir, "direct.yaml")
	if err := os.WriteFile(domainFile, []byte("payload:\n  - '+.example.cn'\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(dir, "config.yaml")
	cfg := `
mode: rule
rule-providers:
  direct-domain:
    type: http
    behavior: domain
    format: yaml
    url: https://cdn.example.invalid/rules/direct.yaml
rules:
  - RULE-SET,direct-domain,DIRECT
  - MATCH,REJECT
`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}

	ov, err := ParseURLOverride("https://cdn.example.invalid/rules/= " + rulesDir)
	if err != nil {
		t.Fatalf("ParseURLOverride: %v", err)
	}
	snap, err := Load(context.Background(), LoadOptions{
		ConfigPath: cfgPath,
		Overrides:  []URLOverride{ov},
		Offline:    true,
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer func() { _ = snap.Close() }()

	// Mutating the source file after Load must not affect the staged Snapshot.
	if err := os.WriteFile(domainFile, []byte("payload:\n  - '+.other.invalid'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := snap.Eval(Query{Host: "www.example.cn"})
	if err != nil {
		t.Fatalf("Eval: %v", err)
	}
	if res.FinalOutbound != "DIRECT" || res.Match.Provider != "direct-domain" {
		t.Fatalf("unexpected result: %+v", res)
	}

	// Wrong URL prefix must NOT fall back to matching basename.
	wrongOv, err := ParseURLOverride("https://wrong.example.invalid/rules/=" + rulesDir)
	if err != nil {
		t.Fatalf("ParseURLOverride: %v", err)
	}
	if _, err := Load(context.Background(), LoadOptions{
		ConfigPath: cfgPath,
		CacheDir:   filepath.Join(dir, "empty-cache"),
		Overrides:  []URLOverride{wrongOv},
		Offline:    true,
	}); err == nil {
		t.Fatal("expected error when override prefix does not match URL")
	}

	// Matching prefix with missing file must fail immediately without falling back to cache.
	missingDir := filepath.Join(dir, "missing")
	if err := os.MkdirAll(missingDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(context.Background(), LoadOptions{
		ConfigPath: cfgPath,
		Overrides:  []URLOverride{{Prefix: "https://cdn.example.invalid/rules/", Dir: missingDir}},
		Offline:    true,
	}); err == nil || !strings.Contains(err.Error(), "override file missing") {
		t.Fatalf("expected missing override error, got %v", err)
	}

	// Path traversal in override URL must be rejected.
	if _, _, err := resolveURLOverride("https://cdn.example.invalid/rules/../../etc/passwd", []URLOverride{ov}); err == nil {
		t.Fatal("expected error for escaping URL path")
	}
}

func TestOfflineRejectsGeoData(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]string{
		"rule": `
mode: rule
rules:
  - GEOSITE,cn,DIRECT
  - MATCH,REJECT
`,
		"sub-rule": `
mode: rule
sub-rules:
  s:
    - GEOIP,cn,DIRECT
rules:
  - MATCH,REJECT
`,
		"dns-policy": `
mode: rule
dns:
  enable: true
  nameserver: [1.1.1.1]
  nameserver-policy:
    geosite:cn: [223.5.5.5]
rules:
  - MATCH,REJECT
`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			cfgPath := filepath.Join(dir, name+".yaml")
			if err := os.WriteFile(cfgPath, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(context.Background(), LoadOptions{
				ConfigPath: cfgPath,
				Offline:    true,
			}); err == nil || !strings.Contains(err.Error(), "offline mode") {
				t.Fatalf("expected offline geo error, got %v", err)
			}
		})
	}
}

func TestEvalModesSelectorDNSBypassAndAudit(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	cfg := `
mode: rule
proxy-providers:
  empty:
    type: inline
    payload:
      - name: dummy
        type: direct
proxy-groups:
  - name: Media
    type: select
    proxies: [DIRECT, Empty]
  - name: Empty
    type: select
    use: [empty]
    filter: '^nomatch$'
dns:
  enable: true
  ipv6: false
  listen: '0.0.0.0:1053'
  enhanced-mode: redir-host
  nameserver: ['1.1.1.1']
  direct-nameserver: ['127.0.0.1:53']
  nameserver-policy:
    '+.ts.net': ['tailscale://tailnet']
tun:
  enable: true
  auto-route: true
  auto-redirect: true
  inet6-address: []
  capture-policy:
    sources: [192.168.0.0/16]
    ports: [80, 443]
    dns-port: 1053
    bypass-mark: 7894
    dns-bypass-rules: true
rule-providers:
  blocked-direct:
    type: inline
    behavior: domain
    payload:
      - '+.direct-after-barrier.example'
  plain-text:
    type: file
    behavior: domain
    format: text
    path: ./plain.txt
rules:
  - DOMAIN-SUFFIX,ts.net,DIRECT
  - DOMAIN-SUFFIX,media.example,Media
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - RULE-SET,blocked-direct,DIRECT
  - RULE-SET,plain-text,REJECT
  - MATCH,Empty
`
	if err := os.WriteFile(filepath.Join(dir, "plain.txt"), []byte("+.ads.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}

	snap, err := Load(context.Background(), LoadOptions{ConfigPath: cfgPath, Offline: true})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer func() { _ = snap.Close() }()

	// Tailscale MagicDNS policy takes precedence over direct-nameserver.
	tsRes, err := snap.Eval(Query{Host: "router.example.ts.net"})
	if err != nil {
		t.Fatalf("Eval ts.net: %v", err)
	}
	if !tsRes.DNSBypassDirect || tsRes.DNSPolicy != "+.ts.net" {
		t.Fatalf("unexpected ts.net result: %+v", tsRes)
	}

	// Empty group reports COMPATIBLE honestly.
	emptyRes, err := snap.Eval(Query{Host: "unknown.example"})
	if err != nil {
		t.Fatalf("Eval unknown: %v", err)
	}
	if emptyRes.FinalOutbound != "COMPATIBLE" {
		t.Fatalf("want COMPATIBLE for empty group, got %q", emptyRes.FinalOutbound)
	}

	// Selector override flips DNS bypass and restores previous state after Eval returns.
	resSel, err := snap.Eval(Query{
		Host:            "www.media.example",
		SelectOverrides: map[string]string{"Media": "Empty"},
	})
	if err != nil {
		t.Fatalf("Eval with selector override: %v", err)
	}
	if resSel.DNSBypassDirect {
		t.Fatalf("expected DNSBypassDirect=false when Media=Empty, got %+v", resSel)
	}
	resRestored, err := snap.Eval(Query{Host: "www.media.example"})
	if err != nil {
		t.Fatalf("Eval after selector restore: %v", err)
	}
	if !resRestored.DNSBypassDirect || resRestored.DNSPolicy != "direct-nameserver" {
		t.Fatalf("expected selector state restored to DIRECT, got %+v", resRestored)
	}

	// Audit catches both blocked DIRECT domain rule after IP barrier and non-MRS provider.
	audit := snap.Audit(AuditOptions{})
	if audit.Summary.DNSBypassBlocked != 1 {
		t.Fatalf("want 1 blocked DIRECT rule, got %+v", audit.DNSBypass)
	}
	if audit.Summary.NonMRSProviders != 1 || audit.NonMRS[0].Name != "plain-text" {
		t.Fatalf("want plain-text flagged as non-MRS, got %+v", audit.NonMRS)
	}

	// Mode DIRECT overrides rules.
	directCfg := filepath.Join(dir, "direct.yaml")
	if err := os.WriteFile(directCfg, []byte("mode: direct\nrules:\n  - MATCH,REJECT\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	directSnap, err := Load(context.Background(), LoadOptions{ConfigPath: directCfg, Offline: true})
	if err != nil {
		t.Fatalf("Load direct mode: %v", err)
	}
	defer func() { _ = directSnap.Close() }()
	dRes, err := directSnap.Eval(Query{Host: "anything.example"})
	if err != nil {
		t.Fatalf("Eval direct mode: %v", err)
	}
	if dRes.FinalOutbound != "DIRECT" || dRes.Match.RuleType != "MODE" {
		t.Fatalf("unexpected direct mode result: %+v", dRes)
	}
}

func TestParseIntentsAndCheck(t *testing.T) {
	intentsYAML := `
direct-hosts:
  goal: Domestic hosts stay direct with DNS bypass.
  expect:
    final: DIRECT
    dns_bypass_direct: true
  hosts:
    - www.taobao.com
    - mclick.simba.taobao.com
explicit-case:
  goal: Private IP matches direct without blocking DNS bypass.
  cases:
    - name: lan-ip
      ip: 192.168.1.1
      expect:
        final: DIRECT
`
	cases, err := ParseIntents([]byte(intentsYAML))
	if err != nil {
		t.Fatalf("ParseIntents: %v", err)
	}
	if len(cases) != 3 {
		t.Fatalf("want 3 expanded assertions, got %d", len(cases))
	}

	// Reject unknown fields and missing expectations.
	for name, bad := range map[string]string{
		"unknown-field": "a:\n  goal: test\n  bogus: true\n  hosts: [a.com]\n  expect:\n    final: DIRECT\n",
		"empty-expect":  "a:\n  goal: test\n  hosts: [a.com]\n  expect: {}\n",
		"no-probes":     "a:\n  goal: test\n",
		"bad-ip":        "a:\n  goal: test\n  cases:\n    - ip: not-an-ip\n      expect:\n        final: DIRECT\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseIntents([]byte(bad)); err == nil {
				t.Fatalf("expected error for %s", name)
			}
		})
	}

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cfg.yaml")
	cfg := `
mode: rule
dns:
  enable: true
  ipv6: false
  listen: '0.0.0.0:1053'
tun:
  enable: true
  auto-route: true
  auto-redirect: true
  inet6-address: []
  capture-policy:
    sources: [192.168.0.0/16]
    ports: [80, 443]
    dns-port: 1053
    bypass-mark: 7894
    dns-bypass-rules: true
rules:
  - DOMAIN-SUFFIX,taobao.com,DIRECT
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - MATCH,REJECT
`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	snap, err := Load(context.Background(), LoadOptions{ConfigPath: cfgPath, Offline: true})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	defer func() { _ = snap.Close() }()

	report, err := snap.Check(cases, AuditOptions{})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if report.Total != 3 || report.Passed != 3 || report.Failed != 0 {
		t.Fatalf("unexpected check report: %+v", report)
	}
}
