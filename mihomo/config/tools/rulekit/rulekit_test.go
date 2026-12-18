package rulekit

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTestFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

const nativeBaseConfig = `
mode: rule
log-level: warning
tailnet:
  enable: true
  advertise-interfaces: [br-lan]
tun:
  enable: true
  stack: system
  auto-route: true
  auto-redirect: true
  inet6-address: []
  capture-policy:
    firewall4-managed: true
    source-interfaces: [br-lan]
    ports: [80, 443]
    dns-port: 1053
    dns-bypass-rules: true
    bypass-mark: 7894
dns:
  enable: true
  listen: 0.0.0.0:1053
  enhanced-mode: redir-host
  default-nameserver: [223.5.5.5]
  nameserver:
    - https://1.1.1.1/dns-query
  nameserver-policy:
    '+.ts.net': 'tailscale://tailnet'
    'rule-set:cn-domain': 'https://doh.pub/dns-query'
proxies:
  - name: hk-node
    type: socks5
    server: 198.51.100.10
    port: 1080
proxy-groups:
  - name: '🚀 节点选择'
    type: select
    proxies: ['🇭🇰 香港节点', DIRECT]
  - name: '🇭🇰 香港节点'
    type: select
    proxies: [hk-node]
  - name: '💬 Google AI'
    type: select
    proxies: ['🇭🇰 香港节点', DIRECT]
  - name: '📢 谷歌FCM'
    type: select
    proxies: [DIRECT, '🚀 节点选择']
  - name: '🎯 全球直连'
    type: select
    proxies: [DIRECT, '🚀 节点选择']
  - name: '🐟 漏网之鱼'
    type: select
    proxies: ['🚀 节点选择', DIRECT]
`

func TestLoadAndSimNativeConfig(t *testing.T) {
	dir := t.TempDir()
	cnDomainFile := writeTestFile(t, dir, "cn-domain.txt", "baidu.com\n+.qq.com\n")
	googleAIFile := writeTestFile(t, dir, "google-ai.list", "DOMAIN-SUFFIX,googleapis.com\nDOMAIN-SUFFIX,gemini.google.com\n")
	fcmFile := writeTestFile(t, dir, "fcm.list", "DOMAIN,fcm.googleapis.com\n")

	cfgBlocked := nativeBaseConfig + `
rule-providers:
  GoogleAI:
    type: file
    behavior: classical
    format: text
    path: ` + googleAIFile + `
  GoogleFCM:
    type: file
    behavior: classical
    format: text
    path: ` + fcmFile + `
  cn-domain:
    type: file
    behavior: domain
    format: text
    path: ` + cnDomainFile + `
rules:
  - RULE-SET,GoogleAI,💬 Google AI
  - RULE-SET,GoogleFCM,📢 谷歌FCM
  - RULE-SET,cn-domain,🎯 全球直连
  - MATCH,🐟 漏网之鱼
`
	cfgBlockedPath := writeTestFile(t, dir, "blocked.yaml", cfgBlocked)

	snapBlocked, err := Load(cfgBlockedPath, "")
	if err != nil {
		t.Fatalf("Load blocked config failed: %v", err)
	}
	defer func() { _ = snapBlocked.Close() }()

	// Classical GoogleAI at rule[0] stops MatchDomainDirect before cn-domain.
	resCN := Eval(snapBlocked, Query{Host: "www.qq.com"})
	if !resCN.DNSBypassEnabled || resCN.DNSBypassDecided {
		t.Fatalf("expected undecided dns bypass for www.qq.com when classical precedes cn-domain, got %+v", resCN)
	}
	if !strings.Contains(resCN.DNSBypassBarrier, "GoogleAI") {
		t.Fatalf("expected GoogleAI barrier, got %q", resCN.DNSBypassBarrier)
	}
	if resCN.DNSPolicy != "rule-set:cn-domain" {
		t.Fatalf("expected dns policy rule-set:cn-domain, got %q", resCN.DNSPolicy)
	}

	// Fix by switching GoogleAI & GoogleFCM to pure behavior: domain.
	googleAIDomain := writeTestFile(t, dir, "google-ai-domain.txt", "+.googleapis.com\n+.gemini.google.com\n")
	fcmDomain := writeTestFile(t, dir, "fcm-domain.txt", "fcm.googleapis.com\n")
	cfgFixed := nativeBaseConfig + `
rule-providers:
  GoogleAI:
    type: file
    behavior: domain
    format: text
    path: ` + googleAIDomain + `
  GoogleFCM:
    type: file
    behavior: domain
    format: text
    path: ` + fcmDomain + `
  cn-domain:
    type: file
    behavior: domain
    format: text
    path: ` + cnDomainFile + `
rules:
  - RULE-SET,GoogleAI,💬 Google AI
  - RULE-SET,GoogleFCM,📢 谷歌FCM
  - RULE-SET,cn-domain,🎯 全球直连
  - MATCH,🐟 漏网之鱼
`
	cfgFixedPath := writeTestFile(t, dir, "fixed.yaml", cfgFixed)

	snapFixed, err := Load(cfgFixedPath, "")
	if err != nil {
		t.Fatalf("Load fixed config failed: %v", err)
	}
	defer func() { _ = snapFixed.Close() }()

	resFixedCN := Eval(snapFixed, Query{Host: "www.qq.com"})
	if !resFixedCN.DNSBypassDecided || !resFixedCN.DNSBypassDirect {
		t.Fatalf("expected decided direct=true for www.qq.com, got %+v", resFixedCN)
	}
	resProxy := Eval(snapFixed, Query{Host: "gemini.google.com"})
	if !resProxy.DNSBypassDecided || resProxy.DNSBypassDirect {
		t.Fatalf("expected decided direct=false for gemini.google.com, got %+v", resProxy)
	}
	resTS := Eval(snapFixed, Query{Host: "router.tailnet.ts.net"})
	if resTS.DNSPolicy != "+.ts.net" {
		t.Fatalf("expected +.ts.net DNS policy, got %q", resTS.DNSPolicy)
	}
}

func TestSimSelectOverrideAndVerify(t *testing.T) {
	dir := t.TempDir()
	cfgYAML := `
mode: rule
proxy-groups:
  - name: G1
    type: select
    proxies: [DIRECT, REJECT]
rules:
  - DOMAIN,app.example.com,G1
  - DOMAIN-SUFFIX,example.com,REJECT
  - MATCH,DIRECT
`
	cfgPath := writeTestFile(t, dir, "sim.yaml", cfgYAML)
	snap, err := Load(cfgPath, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = snap.Close() }()

	res := Eval(snap, Query{
		Host:            "app.example.com",
		AllMatches:      true,
		SelectOverrides: map[string]string{"G1": "REJECT"},
	})
	if res.FinalOutbound != "REJECT" {
		t.Fatalf("expected FinalOutbound=REJECT with select override, got %q", res.FinalOutbound)
	}
	if len(res.AllMatches) != 3 {
		t.Fatalf("expected 3 AllMatches (DOMAIN, DOMAIN-SUFFIX, MATCH), got %d", len(res.AllMatches))
	}

	// Ensure select override was restored after Eval.
	resDefault := Eval(snap, Query{Host: "app.example.com"})
	if resDefault.FinalOutbound != "DIRECT" {
		t.Fatalf("expected restored FinalOutbound=DIRECT, got %q", resDefault.FinalOutbound)
	}

	assertYAML := `
- name: app-default
  host: app.example.com
  expect_target: G1
  expect_final: DIRECT
- name: app-override
  host: app.example.com
  select:
    G1: REJECT
  expect_final: REJECT
- name: should-fail
  host: other.example.com
  expect_target: G1
`
	cases, err := ParseAssertions([]byte(assertYAML))
	if err != nil {
		t.Fatal(err)
	}
	failures := Verify(snap, cases)
	if len(failures) != 1 || failures[0].Name != "should-fail" {
		t.Fatalf("expected exactly 1 failure on 'should-fail', got %+v", failures)
	}
}

func TestAuditShadowingBarrierAndNonMRS(t *testing.T) {
	dir := t.TempDir()
	googleAI := writeTestFile(t, dir, "ai.list", "DOMAIN-SUFFIX,googleapis.com\n")
	fcm := writeTestFile(t, dir, "fcm.list", "DOMAIN,fcm.googleapis.com\n")
	pureDomain := writeTestFile(t, dir, "pure.list", "DOMAIN,a.com\nDOMAIN-SUFFIX,b.com\n")
	splittable := writeTestFile(t, dir, "split.list", "DOMAIN-SUFFIX,c.com\nIP-CIDR,10.0.0.0/8,no-resolve\n")
	mixed := writeTestFile(t, dir, "mixed.list", "DOMAIN-KEYWORD,ads\nPROCESS-NAME,curl\nDOMAIN,ad.example.com\n")
	cnDomain := writeTestFile(t, dir, "cn.txt", "qq.com\n")

	cfgYAML := nativeBaseConfig + `
rule-providers:
  GoogleAI:
    type: file
    behavior: classical
    format: text
    path: ` + googleAI + `
  GoogleFCM:
    type: file
    behavior: classical
    format: text
    path: ` + fcm + `
  PureDomain:
    type: file
    behavior: classical
    format: text
    path: ` + pureDomain + `
  Splittable:
    type: file
    behavior: classical
    format: text
    path: ` + splittable + `
  Mixed:
    type: file
    behavior: classical
    format: text
    path: ` + mixed + `
  cn-domain:
    type: file
    behavior: domain
    format: text
    path: ` + cnDomain + `
rules:
  - RULE-SET,GoogleAI,💬 Google AI
  - RULE-SET,GoogleFCM,📢 谷歌FCM
  - RULE-SET,PureDomain,🚀 节点选择
  - RULE-SET,Splittable,🚀 节点选择
  - RULE-SET,Mixed,REJECT
  - RULE-SET,cn-domain,🎯 全球直连
  - MATCH,🐟 漏网之鱼
`
	cfgPath := writeTestFile(t, dir, "audit.yaml", cfgYAML)
	snap, err := Load(cfgPath, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = snap.Close() }()

	report := Audit(snap, AuditOptions{MaxSamples: 10})

	// Check GoogleAI shadowing GoogleFCM.
	foundShadow := false
	for _, s := range report.Shadowing {
		if strings.Contains(s.EarlierRule, "GoogleAI") && strings.Contains(s.LaterRule, "GoogleFCM") {
			foundShadow = true
			if s.Count != 1 {
				t.Fatalf("expected 1 shadowed entry from GoogleFCM, got %d", s.Count)
			}
		}
	}
	if !foundShadow {
		t.Fatalf("expected GoogleAI -> GoogleFCM shadowing, got %+v", report.Shadowing)
	}

	// Check DNS-bypass barrier.
	if report.DNSBypass == nil || report.DNSBypass.BarrierIndex != 0 {
		t.Fatalf("expected barrier at rule[0], got %+v", report.DNSBypass)
	}
	if len(report.DNSBypass.BlockedDirectRules) == 0 {
		t.Fatalf("expected blocked direct rules after classical barrier, got none")
	}

	// Check Non-MRS classifications.
	classByName := make(map[string]string)
	for _, m := range report.NonMRS {
		classByName[m.Name] = m.Classification
	}
	if classByName["PureDomain"] != "pure_domain" {
		t.Fatalf("expected PureDomain=pure_domain, got %q", classByName["PureDomain"])
	}
	if classByName["Splittable"] != "splittable_domain_ipcidr" {
		t.Fatalf("expected Splittable=splittable_domain_ipcidr, got %q", classByName["Splittable"])
	}
	if classByName["Mixed"] != "has_unsupported" {
		t.Fatalf("expected Mixed=has_unsupported, got %q", classByName["Mixed"])
	}
}

func TestDiffSemanticComparison(t *testing.T) {
	dir := t.TempDir()
	// Config A: GoogleAI (classical, contains +.googleapis.com) swallows fcm.googleapis.com and blocks DNS bypass for qq.com.
	aiA := writeTestFile(t, dir, "ai_a.list", "DOMAIN-SUFFIX,googleapis.com\nDOMAIN-SUFFIX,gemini.google.com\n")
	fcmA := writeTestFile(t, dir, "fcm_a.list", "DOMAIN,fcm.googleapis.com\n")
	cnDomain := writeTestFile(t, dir, "cn.txt", "+.qq.com\n")

	cfgA := writeTestFile(t, dir, "a.yaml", nativeBaseConfig+`
rule-providers:
  GoogleAI:
    type: file
    behavior: classical
    format: text
    path: `+aiA+`
  GoogleFCM:
    type: file
    behavior: classical
    format: text
    path: `+fcmA+`
  cn-domain:
    type: file
    behavior: domain
    format: text
    path: `+cnDomain+`
rules:
  - RULE-SET,GoogleAI,💬 Google AI
  - RULE-SET,GoogleFCM,📢 谷歌FCM
  - RULE-SET,cn-domain,🎯 全球直连
  - MATCH,🐟 漏网之鱼
`)

	// Config B: Pure domain providers, GoogleFCM ordered before GoogleAI (or GoogleAI trimmed), plus a B-only reject domain.
	aiB := writeTestFile(t, dir, "ai_b.txt", "+.gemini.google.com\n")
	fcmB := writeTestFile(t, dir, "fcm_b.txt", "fcm.googleapis.com\n")
	rejectB := writeTestFile(t, dir, "reject_b.txt", "+.b-only-ad.example\n")
	cfgB := writeTestFile(t, dir, "b.yaml", nativeBaseConfig+`
rule-providers:
  GoogleFCM:
    type: file
    behavior: domain
    format: text
    path: `+fcmB+`
  GoogleAI:
    type: file
    behavior: domain
    format: text
    path: `+aiB+`
  RejectB:
    type: file
    behavior: domain
    format: text
    path: `+rejectB+`
  cn-domain:
    type: file
    behavior: domain
    format: text
    path: `+cnDomain+`
rules:
  - RULE-SET,GoogleFCM,📢 谷歌FCM
  - RULE-SET,GoogleAI,💬 Google AI
  - RULE-SET,RejectB,REJECT
  - RULE-SET,cn-domain,🎯 全球直连
  - MATCH,🐟 漏网之鱼
`)

	snapA, err := Load(cfgA, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = snapA.Close() }()

	snapB, err := Load(cfgB, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = snapB.Close() }()

	diff := Diff(snapA, snapB, DiffOptions{
		ExtraQueries: []string{"gemini.google.com", "fcm.googleapis.com", "www.qq.com"},
		MaxSamples:   10,
	})

	if len(diff.RouteChanges) == 0 {
		t.Fatalf("expected RouteChanges for fcm.googleapis.com, got none")
	}
	foundFCMChange := false
	for _, b := range diff.RouteChanges {
		if strings.Contains(b.From, "Google AI") && strings.Contains(b.To, "谷歌FCM") {
			foundFCMChange = true
		}
	}
	if !foundFCMChange {
		t.Fatalf("expected Google AI -> 谷歌FCM route change, got %+v", diff.RouteChanges)
	}

	foundBypassFix := false
	for _, b := range diff.DNSBypassChanges {
		if strings.HasPrefix(b.From, "undecided") && b.To == "direct" {
			foundBypassFix = true
		}
	}
	if !foundBypassFix {
		t.Fatalf("expected undecided -> direct DNS bypass change, got %+v", diff.DNSBypassChanges)
	}

	if diff.BaselineDiff == nil {
		t.Fatalf("expected BaselineDiff to be populated")
	}
	if diff.BaselineDiff.TotalProbes >= diff.TotalProbes {
		t.Fatalf("expected BaselineDiff.TotalProbes (%d) < union TotalProbes (%d) due to B-only RejectB probes",
			diff.BaselineDiff.TotalProbes, diff.TotalProbes)
	}
	for _, b := range diff.BaselineDiff.RouteChanges {
		if strings.Contains(b.To, "REJECT") {
			t.Fatalf("expected B-only REJECT bucket excluded from BaselineDiff, got %+v", b)
		}
	}
}

func TestPackRoundTripMRS(t *testing.T) {
	dir := t.TempDir()
	inClassical := writeTestFile(t, dir, "input.list", strings.Join([]string{
		"DOMAIN-SUFFIX,example.com",
		"DOMAIN,sub.example.com",
		"DOMAIN,exact.org",
		"DOMAIN-SUFFIX,.exact.org",
		"DOMAIN-SUFFIX,excluded.net",
		"DOMAIN-KEYWORD,badkw",
		"PROCESS-NAME,curl",
		"IP-CIDR,192.0.2.0/25,no-resolve",
		"IP-CIDR,192.0.2.128/25,no-resolve",
		"IP-CIDR,198.51.100.0/24,no-resolve",
	}, "\n"))
	excludeFile := writeTestFile(t, dir, "exclude.txt", "+.excluded.net\n198.51.100.0/24\n")
	domainMRS := filepath.Join(dir, "out-domain.mrs")
	ipMRS := filepath.Join(dir, "out-ip.mrs")

	res, err := pack(packOptions{
		Inputs:       []packInput{{Path: inClassical, Format: "auto"}},
		ExcludePaths: []string{excludeFile},
		DomainOut:    domainMRS,
		IPOut:        ipMRS,
	})
	if err != nil {
		t.Fatalf("Pack failed: %v", err)
	}

	// Domain expectations: sub.example.com pruned by +.example.com; exact.org + .exact.org merged into +.exact.org;
	// excluded.net excluded -> 2 remaining patterns (+example.com, +.exact.org).
	if res.DomainCount != 2 {
		t.Fatalf("expected DomainCount=2, got %d (pruned=%d)", res.DomainCount, res.DomainPruned)
	}
	// IP expectations: 192.0.2.0/25 + 192.0.2.128/25 merged into 192.0.2.0/24; 198.51.100.0/24 excluded -> 1 CIDR (3 raw - 1 kept = 2).
	if res.IPCount != 1 || res.IPMerged != 2 {
		t.Fatalf("expected IPCount=1, IPMerged=2, got IPCount=%d IPMerged=%d", res.IPCount, res.IPMerged)
	}
	if res.DroppedCounts["DOMAIN-KEYWORD"] != 1 || res.DroppedCounts["PROCESS-NAME"] != 1 {
		t.Fatalf("unexpected DroppedCounts: %+v", res.DroppedCounts)
	}

	// Load generated .mrs files back through real mihomo Load & Eval.
	cfgPath := writeTestFile(t, dir, "mrs.yaml", `
mode: rule
rule-providers:
  packed-domain:
    type: file
    behavior: domain
    format: mrs
    path: `+domainMRS+`
  packed-ip:
    type: file
    behavior: ipcidr
    format: mrs
    path: `+ipMRS+`
rules:
  - RULE-SET,packed-domain,REJECT
  - RULE-SET,packed-ip,REJECT,no-resolve
  - MATCH,DIRECT
`)
	snap, err := Load(cfgPath, "")
	if err != nil {
		t.Fatalf("Load packed .mrs config failed: %v", err)
	}
	defer func() { _ = snap.Close() }()

	if got := Eval(snap, Query{Host: "a.sub.example.com"}).FinalOutbound; got != "REJECT" {
		t.Fatalf("expected a.sub.example.com -> REJECT via .mrs, got %q", got)
	}
	if got := Eval(snap, Query{Host: "exact.org"}).FinalOutbound; got != "REJECT" {
		t.Fatalf("expected exact.org -> REJECT via .mrs, got %q", got)
	}
	if got := Eval(snap, Query{Host: "excluded.net"}).FinalOutbound; got != "DIRECT" {
		t.Fatalf("expected excluded.net -> DIRECT, got %q", got)
	}
	if got := Eval(snap, Query{IP: "192.0.2.200"}).FinalOutbound; got != "REJECT" {
		t.Fatalf("expected 192.0.2.200 -> REJECT via ip .mrs, got %q", got)
	}
	if got := Eval(snap, Query{IP: "198.51.100.1"}).FinalOutbound; got != "DIRECT" {
		t.Fatalf("expected excluded 198.51.100.1 -> DIRECT, got %q", got)
	}
}

func TestLoadAutoFetchAndCache(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("DOMAIN,fetched.example.com\n"))
	}))
	srvClosed := false
	defer func() {
		if !srvClosed {
			srv.Close()
		}
	}()

	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "cache")
	cfgPath := writeTestFile(t, dir, "remote.yaml", `
mode: rule
rule-providers:
  Remote:
    type: http
    behavior: classical
    format: text
    url: `+srv.URL+`/remote.list
rules:
  - RULE-SET,Remote,REJECT
  - MATCH,DIRECT
`)

	// Offline mode must fail when cache does not exist yet.
	if _, err := LoadWithOptions(LoadOptions{ConfigPath: cfgPath, CacheDir: cacheDir, Offline: true}); err == nil {
		t.Fatalf("expected offline LoadWithOptions to fail with empty cache")
	}

	// Default auto-fetch populates cache via mihomo HTTPVehicle.
	snap1, err := Load(cfgPath, cacheDir)
	if err != nil {
		t.Fatalf("Load auto-fetch failed: %v", err)
	}
	if got := Eval(snap1, Query{Host: "fetched.example.com"}).FinalOutbound; got != "REJECT" {
		_ = snap1.Close()
		t.Fatalf("expected fetched.example.com -> REJECT, got %q", got)
	}
	_ = snap1.Close()

	// After stopping the HTTP server, offline reload succeeds purely from cache.
	srv.Close()
	srvClosed = true
	snap2, err := LoadWithOptions(LoadOptions{ConfigPath: cfgPath, CacheDir: cacheDir, Offline: true})
	if err != nil {
		t.Fatalf("offline LoadWithOptions after cache failed: %v", err)
	}
	defer func() { _ = snap2.Close() }()

	if got := Eval(snap2, Query{Host: "fetched.example.com"}).FinalOutbound; got != "REJECT" {
		t.Fatalf("expected fetched.example.com -> REJECT offline, got %q", got)
	}
}

func TestBuildManifest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ai.list":
			_, _ = w.Write([]byte("DOMAIN-SUFFIX,gemini.google.com\nDOMAIN-SUFFIX,openai.com\nDOMAIN-KEYWORD,ignored\n"))
		case "/cn-ip.txt":
			_, _ = w.Write([]byte("110.242.68.0/24\n10.0.0.0/8\n"))
		case "/private-ip.txt":
			_, _ = w.Write([]byte("10.0.0.0/8\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "cache")
	outDir := filepath.Join(dir, "out")
	manifestPath := writeTestFile(t, dir, "manifest.yaml", `
sources:
  upstream-ai:
    url: `+srv.URL+`/ai.list
    intent: AI domains
  upstream-cn-ip:
    url: `+srv.URL+`/cn-ip.txt
  upstream-private-ip:
    url: `+srv.URL+`/private-ip.txt
sets:
  - name: google-ai
    behavior: domain
    intent: Google AI hosts
    inline:
      - '+.gemini.google.com'
      - '+.googleapis.com'
  - name: ai
    behavior: domain
    intent: Non-Google AI hosts
    inputs: [upstream-ai]
    excludes: [google-ai]
  - name: private-ip
    behavior: ipcidr
    inputs: [upstream-private-ip]
  - name: cn-ip
    behavior: ipcidr
    inputs: [upstream-cn-ip]
    excludes: [private-ip]
`)

	report, err := Build(context.Background(), BuildOptions{
		ManifestPath: manifestPath,
		CacheDir:     cacheDir,
		OutDir:       outDir,
	})
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	if len(report.Artifacts) != 4 {
		t.Fatalf("expected 4 artifacts, got %d", len(report.Artifacts))
	}
	if _, err := os.Stat(filepath.Join(outDir, "manifest.json")); err != nil {
		t.Fatalf("expected manifest.json: %v", err)
	}

	// Verify offline rebuild succeeds cleanly from cache.
	if _, err := Build(context.Background(), BuildOptions{
		ManifestPath: manifestPath,
		CacheDir:     cacheDir,
		OutDir:       outDir,
		Offline:      true,
	}); err != nil {
		t.Fatalf("offline Build failed: %v", err)
	}

	// Verify google-ai was excluded from ai and private-ip was excluded from cn-ip.
	cfgPath := writeTestFile(t, dir, "built.yaml", `
mode: rule
rule-providers:
  ai:
    type: file
    behavior: domain
    format: mrs
    path: `+filepath.Join(outDir, "ai.mrs")+`
  cn-ip:
    type: file
    behavior: ipcidr
    format: mrs
    path: `+filepath.Join(outDir, "cn-ip.mrs")+`
rules:
  - RULE-SET,ai,REJECT
  - RULE-SET,cn-ip,DIRECT,no-resolve
  - MATCH,DIRECT
`)
	snap, err := Load(cfgPath, "")
	if err != nil {
		t.Fatalf("Load built config failed: %v", err)
	}
	defer func() { _ = snap.Close() }()

	if got := Eval(snap, Query{Host: "api.openai.com"}).Match.Provider; got != "ai" {
		t.Fatalf("expected api.openai.com to match ai, got %q", got)
	}
	if got := Eval(snap, Query{Host: "gemini.google.com"}).Match.Provider; got != "" {
		t.Fatalf("expected gemini.google.com excluded from ai, got provider %q", got)
	}
	if len(snap.Providers["cn-ip"].IPCidrEntries) != 1 || snap.Providers["cn-ip"].IPCidrEntries[0].String() != "110.242.68.0/24" {
		t.Fatalf("expected only 110.242.68.0/24 in cn-ip after excluding private-ip, got %+v", snap.Providers["cn-ip"].IPCidrEntries)
	}
}

func TestBuildManifestExcludeInline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("+.ad.example.com\n+.crl.example.com\n"))
	}))
	defer srv.Close()

	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "cache")
	outDir := filepath.Join(dir, "out")
	manifestPath := writeTestFile(t, dir, "manifest.yaml", `
sources:
  ads:
    url: `+srv.URL+`/ads.txt
sets:
  - name: reject
    behavior: domain
    inputs: [ads]
    exclude_inline:
      - '+.crl.example.com'
`)
	if _, err := Build(context.Background(), BuildOptions{
		ManifestPath: manifestPath,
		CacheDir:     cacheDir,
		OutDir:       outDir,
	}); err != nil {
		t.Fatalf("Build failed: %v", err)
	}

	cfgPath := writeTestFile(t, dir, "cfg.yaml", `
mode: rule
rule-providers:
  reject:
    type: file
    behavior: domain
    format: mrs
    path: `+filepath.Join(outDir, "reject.mrs")+`
rules:
  - RULE-SET,reject,REJECT
  - MATCH,DIRECT
`)
	snap, err := Load(cfgPath, "")
	if err != nil {
		t.Fatalf("Load built config failed: %v", err)
	}
	defer func() { _ = snap.Close() }()

	if got := Eval(snap, Query{Host: "banner.ad.example.com"}).FinalOutbound; got != "REJECT" {
		t.Fatalf("expected banner.ad.example.com -> REJECT, got %q", got)
	}
	if got := Eval(snap, Query{Host: "crl.example.com"}).FinalOutbound; got != "DIRECT" {
		t.Fatalf("expected crl.example.com excluded -> DIRECT, got %q", got)
	}
}

func TestServeAPI(t *testing.T) {
	dir := t.TempDir()
	rulesDir := filepath.Join(dir, "ruleset")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	inA := writeTestFile(t, dir, "old.list", "DOMAIN-SUFFIX,example.com\n")
	inB := writeTestFile(t, dir, "new.txt", "+.example.com\n")
	if _, err := pack(packOptions{
		Inputs:    []packInput{{Path: inB, Format: "domain"}},
		DomainOut: filepath.Join(rulesDir, "example.mrs"),
	}); err != nil {
		t.Fatal(err)
	}

	cfgA := writeTestFile(t, dir, "a.yaml", `
mode: rule
rule-providers:
  Old:
    type: file
    behavior: classical
    format: text
    path: `+inA+`
rules:
  - RULE-SET,Old,DIRECT
  - MATCH,DIRECT
`)
	cfgB := writeTestFile(t, dir, "b.yaml", `
mode: rule
rule-providers:
  New:
    type: file
    behavior: domain
    format: mrs
    path: ruleset/example.mrs
rules:
  - RULE-SET,New,REJECT
  - MATCH,DIRECT
`)
	assertionsPath := writeTestFile(t, dir, "assertions.yaml", `
- name: reject-example
  host: app.example.com
  expect_target: REJECT
`)

	srv, err := NewServer(ServerOptions{
		ConfigA:        cfgA,
		ConfigB:        cfgB,
		RulesDir:       rulesDir,
		AssertionsPath: assertionsPath,
		MaxSamples:     10,
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	defer func() { _ = srv.Close() }()

	if ov := srv.Overview(); ov.Diff == nil || len(ov.Diff.RouteChanges) == 0 {
		t.Fatalf("expected non-empty route changes in srv.Overview(), got %+v", ov.Diff)
	}
	if a := srv.Audit(); a.Summary.TotalRules == 0 {
		t.Fatalf("expected non-zero rules in srv.Audit(), got %+v", a.Summary)
	}
	if d := srv.Diff(); d == nil || len(d.RouteChanges) == 0 {
		t.Fatalf("expected non-empty route changes in srv.Diff(), got %+v", d)
	}
	if sr, simErr := srv.Sim(SimRequest{Host: "app.example.com"}); simErr != nil || sr.A == nil || sr.A.FinalOutbound != "DIRECT" || sr.B.FinalOutbound != "REJECT" {
		t.Fatalf("unexpected srv.Sim() response: err=%v resp=%+v", simErr, sr)
	}
	if _, simErr := srv.Sim(SimRequest{Host: "app.example.com", Select: map[string]string{"Missing": "Node"}}); simErr == nil {
		t.Fatalf("expected invalid selector override to return error")
	}

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/overview", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/overview status=%d body=%s", rec.Code, rec.Body.String())
	}
	var overview OverviewResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &overview); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if overview.Diff == nil || len(overview.Diff.RouteChanges) == 0 {
		t.Fatalf("expected non-empty route changes in overview, got %+v", overview.Diff)
	}
	if len(overview.Assertions) != 1 || !overview.Assertions[0].Passed {
		t.Fatalf("expected 1 passing assertion, got %+v", overview.Assertions)
	}

	simBody := bytes.NewBufferString(`{"host":"app.example.com"}`)
	recSim := httptest.NewRecorder()
	srv.ServeHTTP(recSim, httptest.NewRequest(http.MethodPost, "/api/sim", simBody))
	if recSim.Code != http.StatusOK {
		t.Fatalf("POST /api/sim status=%d body=%s", recSim.Code, recSim.Body.String())
	}
	var simResp SimResponse
	if err := json.Unmarshal(recSim.Body.Bytes(), &simResp); err != nil {
		t.Fatalf("decode sim response: %v", err)
	}
	if simResp.A == nil || simResp.A.FinalOutbound != "DIRECT" || simResp.B.FinalOutbound != "REJECT" {
		t.Fatalf("unexpected sim response: %+v", simResp)
	}
}

func TestLoadHTTPRuleProvidersFromRulesDir(t *testing.T) {
	dir := t.TempDir()
	rulesDir := filepath.Join(dir, "rules")
	cacheDir := filepath.Join(dir, "cache")
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatal(err)
	}

	byPathIn := writeTestFile(t, dir, "by-path.txt", "+.bypath.example.com\n")
	if _, err := pack(packOptions{
		Inputs:    []packInput{{Path: byPathIn, Format: "domain"}},
		DomainOut: filepath.Join(rulesDir, "custom-name.mrs"),
	}); err != nil {
		t.Fatal(err)
	}

	byURLIn := writeTestFile(t, dir, "by-url.txt", "+.byurl.example.com\n")
	if _, err := pack(packOptions{
		Inputs:    []packInput{{Path: byURLIn, Format: "domain"}},
		DomainOut: filepath.Join(rulesDir, "from-url.mrs"),
	}); err != nil {
		t.Fatal(err)
	}

	fallbackURL := "https://example.invalid/rules/fallback.mrs"
	fallbackIn := writeTestFile(t, dir, "fallback.txt", "+.fallback.example.com\n")
	if _, err := pack(packOptions{
		Inputs:    []packInput{{Path: fallbackIn, Format: "domain"}},
		DomainOut: CachePath(cacheDir, fallbackURL),
	}); err != nil {
		t.Fatal(err)
	}

	// Verify both path basename and URL basename resolve from RulesDir with CacheDir="".
	cfgRulesDirOnly := writeTestFile(t, dir, "rulesdir-only.yaml", `
mode: rule
rule-providers:
  ByPath:
    type: http
    behavior: domain
    format: mrs
    url: https://example.invalid/remote/unmatched.mrs
    path: ruleset/custom-name.mrs
  ByURL:
    type: http
    behavior: domain
    format: mrs
    url: https://example.invalid/remote/from-url.mrs?v=1#frag
rules:
  - RULE-SET,ByPath,REJECT
  - RULE-SET,ByURL,DIRECT
  - MATCH,DIRECT
`)
	snapRulesDir, err := LoadWithOptions(LoadOptions{
		ConfigPath: cfgRulesDirOnly,
		RulesDir:   rulesDir,
	})
	if err != nil {
		t.Fatalf("LoadWithOptions with RulesDir failed: %v", err)
	}
	defer func() { _ = snapRulesDir.Close() }()

	if got := Eval(snapRulesDir, Query{Host: "a.bypath.example.com"}).FinalOutbound; got != "REJECT" {
		t.Fatalf("expected ByPath hit -> REJECT, got %q", got)
	}
	if got := Eval(snapRulesDir, Query{Host: "a.byurl.example.com"}).Match.Provider; got != "ByURL" {
		t.Fatalf("expected ByURL hit -> provider ByURL, got %q", got)
	}

	// Verify fallback to CacheDir when absent from RulesDir.
	cfgFallback := writeTestFile(t, dir, "fallback.yaml", `
mode: rule
rule-providers:
  ByPath:
    type: http
    behavior: domain
    format: mrs
    url: https://example.invalid/remote/unmatched.mrs
    path: ruleset/custom-name.mrs
  CachedOnly:
    type: http
    behavior: domain
    format: mrs
    url: `+fallbackURL+`
rules:
  - RULE-SET,ByPath,REJECT
  - RULE-SET,CachedOnly,REJECT
  - MATCH,DIRECT
`)
	snapFallback, err := LoadWithOptions(LoadOptions{
		ConfigPath: cfgFallback,
		CacheDir:   cacheDir,
		RulesDir:   rulesDir,
	})
	if err != nil {
		t.Fatalf("LoadWithOptions with RulesDir + CacheDir fallback failed: %v", err)
	}
	defer func() { _ = snapFallback.Close() }()

	if got := Eval(snapFallback, Query{Host: "a.fallback.example.com"}).FinalOutbound; got != "REJECT" {
		t.Fatalf("expected CachedOnly fallback hit -> REJECT, got %q", got)
	}
}

func TestPackSubtractPartialApexAndSubdomain(t *testing.T) {
	dir := t.TempDir()
	inFile := writeTestFile(t, dir, "in.txt", "+.a.example.com\n+.b.example.com\n")
	exFile := writeTestFile(t, dir, "ex.txt", "a.example.com\n.b.example.com\n")
	outMrs := filepath.Join(dir, "out.mrs")
	exMrs := filepath.Join(dir, "ex.mrs")

	if _, err := pack(packOptions{
		Inputs:    []packInput{{Path: exFile, Format: "domain"}},
		DomainOut: exMrs,
	}); err != nil {
		t.Fatal(err)
	}
	res, err := pack(packOptions{
		Inputs:       []packInput{{Path: inFile, Format: "domain"}},
		ExcludePaths: []string{exFile},
		DomainOut:    outMrs,
	})
	if err != nil {
		t.Fatalf("Pack failed: %v", err)
	}
	if res.DomainCount != 2 {
		t.Fatalf("expected 2 domain entries (.a.example.com, b.example.com), got %d", res.DomainCount)
	}

	cfgPath := writeTestFile(t, dir, "cfg.yaml", `
mode: rule
rule-providers:
  Earlier:
    type: file
    behavior: domain
    format: mrs
    path: `+exMrs+`
  Later:
    type: file
    behavior: domain
    format: mrs
    path: `+outMrs+`
rules:
  - RULE-SET,Earlier,DIRECT
  - RULE-SET,Later,REJECT
  - MATCH,DIRECT
`)
	snap, err := Load(cfgPath, "")
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	defer func() { _ = snap.Close() }()

	if got := Eval(snap, Query{Host: "a.example.com"}).FinalOutbound; got != "DIRECT" {
		t.Fatalf("expected a.example.com -> DIRECT, got %q", got)
	}
	if got := Eval(snap, Query{Host: "sub.a.example.com"}).FinalOutbound; got != "REJECT" {
		t.Fatalf("expected sub.a.example.com -> REJECT, got %q", got)
	}
	if got := Eval(snap, Query{Host: "b.example.com"}).FinalOutbound; got != "REJECT" {
		t.Fatalf("expected b.example.com -> REJECT, got %q", got)
	}
	if got := Eval(snap, Query{Host: "sub.b.example.com"}).FinalOutbound; got != "DIRECT" {
		t.Fatalf("expected sub.b.example.com -> DIRECT, got %q", got)
	}

	report := Audit(snap, AuditOptions{MaxSamples: 10})
	if report.Summary.ShadowingPairs != 0 {
		t.Fatalf("expected 0 shadowing pairs after subtraction, got %+v", report.Shadowing)
	}
}

func TestExactIPSubtractionAndFailFastDomainExclusion(t *testing.T) {
	dir := t.TempDir()
	inIP := writeTestFile(t, dir, "in-ip.txt", "192.0.2.0/24\n")
	exIP := writeTestFile(t, dir, "ex-ip.txt", "192.0.2.0/32\n192.0.2.255/32\n")
	outIP := filepath.Join(dir, "out-ip.mrs")

	if _, err := pack(packOptions{
		Inputs:       []packInput{{Path: inIP, Format: "ipcidr"}},
		ExcludePaths: []string{exIP},
		IPOut:        outIP,
	}); err != nil {
		t.Fatalf("pack IP failed: %v", err)
	}
	cfgPath := writeTestFile(t, dir, "ip.yaml", `
mode: rule
rule-providers:
  Sub:
    type: file
    behavior: ipcidr
    format: mrs
    path: `+outIP+`
rules:
  - RULE-SET,Sub,REJECT,no-resolve
  - MATCH,DIRECT
`)
	snap, err := Load(cfgPath, "")
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	defer func() { _ = snap.Close() }()

	if got := Eval(snap, Query{IP: "192.0.2.0"}).FinalOutbound; got != "DIRECT" {
		t.Fatalf("expected 192.0.2.0 excluded -> DIRECT, got %q", got)
	}
	if got := Eval(snap, Query{IP: "192.0.2.255"}).FinalOutbound; got != "DIRECT" {
		t.Fatalf("expected 192.0.2.255 excluded -> DIRECT, got %q", got)
	}
	if got := Eval(snap, Query{IP: "192.0.2.128"}).FinalOutbound; got != "REJECT" {
		t.Fatalf("expected 192.0.2.128 preserved -> REJECT, got %q", got)
	}

	// Broader parent +.example.org covers exclude +.crl.example.org; positive .mrs cannot represent it and must fail fast.
	inDom := writeTestFile(t, dir, "in-dom.txt", "+.example.org\nkeep.test\n")
	exDom := writeTestFile(t, dir, "ex-dom.txt", "+.crl.example.org\n")
	if _, err := pack(packOptions{
		Inputs:       []packInput{{Path: inDom, Format: "domain"}},
		ExcludePaths: []string{exDom},
		DomainOut:    filepath.Join(dir, "out-dom.mrs"),
	}); err == nil {
		t.Fatalf("expected fail-fast error when broader domain covers excluded child")
	}
}

func TestModeDirectCompatibleSelectorAndDirectNameserver(t *testing.T) {
	dir := t.TempDir()

	// mode: direct must bypass rules.
	cfgDirect := writeTestFile(t, dir, "direct.yaml", `
mode: direct
rules:
  - MATCH,REJECT
`)
	snapDirect, err := Load(cfgDirect, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = snapDirect.Close() }()
	if got := Eval(snapDirect, Query{Host: "example.com"}).FinalOutbound; got != "DIRECT" {
		t.Fatalf("expected mode:direct -> DIRECT, got %q", got)
	}

	// Empty proxy group resolves to COMPATIBLE, invalid selector fails, and direct domain uses direct-nameserver.
	tailscaleList := writeTestFile(t, dir, "ts.txt", "controlplane.tailscale.com\n")
	cfgFull := writeTestFile(t, dir, "full.yaml", `
mode: rule
tun:
  enable: true
  stack: system
  auto-route: true
  auto-redirect: true
  inet6-address: []
  capture-policy:
    sources: [192.168.0.0/16]
    ports: [80, 443]
    dns-port: 1053
    bypass-mark: 7894
    dns-bypass-rules: true
dns:
  enable: true
  listen: 0.0.0.0:1053
  enhanced-mode: redir-host
  default-nameserver: [223.5.5.5]
  direct-nameserver: [127.0.0.1:53]
  nameserver: [https://1.1.1.1/dns-query]
proxy-providers:
  empty:
    type: inline
    payload:
      - name: sample-direct
        type: direct
proxy-groups:
  - name: EmptyAI
    type: url-test
    filter: ^nonmatching$
    use: [empty]
  - name: Pick
    type: select
    proxies: [DIRECT, REJECT]
rule-providers:
  Tailscale:
    type: file
    behavior: domain
    format: text
    path: `+tailscaleList+`
rules:
  - RULE-SET,Tailscale,DIRECT
  - DOMAIN,ai.example.com,EmptyAI
  - DOMAIN,pick.example.com,Pick
  - MATCH,DIRECT
`)
	snapFull, err := Load(cfgFull, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = snapFull.Close() }()

	if res := Eval(snapFull, Query{Host: "ai.example.com"}); res.FinalOutbound != "COMPATIBLE" {
		t.Fatalf("expected empty group FinalOutbound=COMPATIBLE, got %q (chain=%v)", res.FinalOutbound, res.TargetChain)
	}
	if _, err := EvalChecked(snapFull, Query{Host: "pick.example.com", SelectOverrides: map[string]string{"Pick": "Missing"}}); err == nil {
		t.Fatalf("expected invalid selector member to return error")
	}
	if res := Eval(snapFull, Query{Host: "controlplane.tailscale.com"}); res.DNSPolicy != "direct-nameserver" || len(res.DNSServers) != 1 || res.DNSServers[0] != "127.0.0.1:53" {
		t.Fatalf("expected direct-nameserver [127.0.0.1:53], got policy=%q servers=%v", res.DNSPolicy, res.DNSServers)
	}
}

func TestStrictAssertionsIntentCoverageAndImmutableSnapshot(t *testing.T) {
	if _, err := ParseAssertions([]byte("- host: example.com\n  expect_targte: DIRECT\n")); err == nil {
		t.Fatalf("expected unknown assertion field to fail strict YAML decode")
	}
	if _, err := ParseAssertions([]byte("- name: empty\n  host: example.com\n")); err == nil {
		t.Fatalf("expected assertion without expectations to fail")
	}

	intents, err := ParseIntents([]byte("- id: ai\n  goal: route AI\n  examples: [chatgpt.com]\n"))
	if err != nil {
		t.Fatal(err)
	}
	cases, err := ParseAssertions([]byte("- name: ok\n  intent: ai\n  host: claude.ai\n  expect_target: AI\n"))
	if err != nil {
		t.Fatal(err)
	}
	gaps := VerifyIntentCoverage(intents, cases)
	if len(gaps) != 1 || !strings.Contains(gaps[0], "chatgpt.com") {
		t.Fatalf("expected missing example gap for chatgpt.com, got %v", gaps)
	}

	// Verify snapshots are copied into private staging and unaffected by subsequent disk edits.
	dir := t.TempDir()
	domPath := writeTestFile(t, dir, "rules.txt", "old.example.org\n")
	cfgPath := writeTestFile(t, dir, "snap.yaml", `
mode: rule
rule-providers:
  Dom:
    type: file
    behavior: domain
    format: text
    path: `+domPath+`
rules:
  - RULE-SET,Dom,REJECT
  - MATCH,DIRECT
`)
	snap, err := Load(cfgPath, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = snap.Close() }()

	if got := Eval(snap, Query{Host: "old.example.org"}).FinalOutbound; got != "REJECT" {
		t.Fatalf("expected initial old.example.org -> REJECT, got %q", got)
	}
	writeTestFile(t, dir, "rules.txt", "new.example.org\n")
	if got := Eval(snap, Query{Host: "old.example.org"}).FinalOutbound; got != "REJECT" {
		t.Fatalf("expected immutable snapshot to still route old.example.org -> REJECT, got %q", got)
	}
	if got := Eval(snap, Query{Host: "new.example.org"}).FinalOutbound; got != "DIRECT" {
		t.Fatalf("expected immutable snapshot not to pick up new.example.org, got %q", got)
	}
}

func TestDiffMatchFallbackAndOfflineRejectsGeoSite(t *testing.T) {
	dir := t.TempDir()
	cfgA := writeTestFile(t, dir, "a.yaml", "mode: rule\nrules:\n  - MATCH,DIRECT\n")
	cfgB := writeTestFile(t, dir, "b.yaml", "mode: rule\nrules:\n  - MATCH,REJECT\n")
	snapA, err := Load(cfgA, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = snapA.Close() }()
	snapB, err := Load(cfgB, "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = snapB.Close() }()

	diff := Diff(snapA, snapB, DiffOptions{})
	if len(diff.RouteChanges) == 0 {
		t.Fatalf("expected MATCH,DIRECT vs MATCH,REJECT to report fallback route changes, got 0")
	}

	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		http.NotFound(w, r)
	}))
	defer srv.Close()

	cfgGeo := writeTestFile(t, dir, "geo.yaml", "mode: rule\ngeodata-mode: false\ngeoip-url: "+srv.URL+"/geo.dat\nrules:\n  - GEOSITE,cn,DIRECT\n  - MATCH,DIRECT\n")
	if _, err := LoadWithOptions(LoadOptions{ConfigPath: cfgGeo, Offline: true}); err == nil {
		t.Fatalf("expected offline LoadWithOptions to reject GEOSITE rule")
	}
	if hits != 0 {
		t.Fatalf("expected 0 HTTP requests in offline mode, got %d", hits)
	}
}
