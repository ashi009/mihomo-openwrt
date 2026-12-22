package rulekit

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func loadSnapshot(t *testing.T, opts LoadOptions) *Snapshot {
	t.Helper()
	snap, err := Load(t.Context(), opts)
	if err != nil {
		t.Fatalf("Load(%s): %v", opts.ConfigPath, err)
	}
	t.Cleanup(func() {
		if err := snap.Close(); err != nil {
			t.Errorf("Snapshot.Close: %v", err)
		}
	})
	return snap
}

func TestLoadOverrideStrictAndImmutableSnapshot(t *testing.T) {
	dir := t.TempDir()
	rulesDir := filepath.Join(dir, "rules")
	domainFile := filepath.Join(rulesDir, "direct.yaml")
	writeFile(t, domainFile, "payload:\n  - '+.example.cn'\n")

	// Create target files for traversal and symlink-escape tests so failures prove
	// the security check rejected them rather than ENOENT.
	writeFile(t, filepath.Join(rulesDir, "secret.yaml"), "payload:\n  - '+.secret.invalid'\n")
	outsideFile := filepath.Join(dir, "outside.yaml")
	writeFile(t, outsideFile, "payload:\n  - '+.outside.invalid'\n")
	symlinkPath := filepath.Join(rulesDir, "escape.yaml")
	if err := os.Symlink(outsideFile, symlinkPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	const ruleURL = "https://cdn.example.invalid/rules/direct.yaml"
	cfgPath := filepath.Join(dir, "config.yaml")
	writeFile(t, cfgPath, `
mode: rule
rule-providers:
  direct-domain:
    type: http
    behavior: domain
    format: yaml
    url: `+ruleURL+`
rules:
  - RULE-SET,direct-domain,DIRECT
  - MATCH,REJECT
`)

	ov, err := ParseURLOverride("https://cdn.example.invalid/rules/= " + rulesDir)
	if err != nil {
		t.Fatalf("ParseURLOverride: %v", err)
	}
	snap := loadSnapshot(t, LoadOptions{
		ConfigPath: cfgPath,
		Overrides:  []URLOverride{ov},
		Offline:    true,
	})

	// Mutating the source file after Load must not affect the staged Snapshot.
	writeFile(t, domainFile, "payload:\n  - '+.other.invalid'\n")
	res, err := snap.Eval(t.Context(), Query{Host: "www.example.cn"})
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
	if _, err := Load(t.Context(), LoadOptions{
		ConfigPath: cfgPath,
		CacheDir:   filepath.Join(dir, "empty-cache"),
		Overrides:  []URLOverride{wrongOv},
		Offline:    true,
	}); err == nil {
		t.Fatal("expected error when override prefix does not match URL")
	}

	// Pre-populate a valid cache file; a matching override with missing file must still fail.
	cacheDir := filepath.Join(dir, "cache")
	writeFile(t, cachePath(cacheDir, ruleURL, nil), "payload:\n  - '+.cached.invalid'\n")
	missingDir := filepath.Join(dir, "missing")
	if err := os.MkdirAll(missingDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(t.Context(), LoadOptions{
		ConfigPath: cfgPath,
		CacheDir:   cacheDir,
		Overrides:  []URLOverride{{Prefix: "https://cdn.example.invalid/rules/", Dir: missingDir}},
		Offline:    true,
	}); err == nil || !strings.Contains(err.Error(), "override file missing") {
		t.Fatalf("expected missing override error without cache fallback, got %v", err)
	}

	// Path traversal and symlink escaping override dir must be rejected.
	for name, badURL := range map[string]string{
		"traversal": "https://cdn.example.invalid/rules/../../secret.yaml",
		"symlink":   "https://cdn.example.invalid/rules/escape.yaml",
	} {
		t.Run(name, func(t *testing.T) {
			badCfg := filepath.Join(dir, name+".yaml")
			writeFile(t, badCfg, `
mode: rule
rule-providers:
  p:
    type: http
    behavior: domain
    format: yaml
    url: `+badURL+`
rules:
  - RULE-SET,p,DIRECT
  - MATCH,REJECT
`)
			if _, err := Load(t.Context(), LoadOptions{
				ConfigPath: badCfg,
				Overrides:  []URLOverride{ov},
				Offline:    true,
			}); err == nil {
				t.Fatalf("expected error for %s override URL %s", name, badURL)
			}
		})
	}
}

func TestOfflineGeoBlockingAndLanException(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "unexpected network call", http.StatusInternalServerError)
	}))
	defer srv.Close()

	dir := t.TempDir()
	geoURLs := "\ngeox-url:\n  geoip: " + srv.URL + "/geoip.dat\n  mmdb: " + srv.URL + "/geoip.metadb\n  geosite: " + srv.URL + "/geosite.dat\n  asn: " + srv.URL + "/asn.mmdb\n"
	cases := map[string]string{
		"rule": "mode: rule\n" + geoURLs + `
rules:
  - GEOSITE,cn,DIRECT
  - MATCH,REJECT
`,
		"nested-and": "mode: rule\n" + geoURLs + `
rules:
  - AND,((GEOSITE,cn),(DOMAIN-SUFFIX,example.com)),DIRECT
  - MATCH,REJECT
`,
		"sub-rule": "mode: rule\n" + geoURLs + `
sub-rules:
  s:
    - GEOIP,cn,DIRECT
rules:
  - MATCH,REJECT
`,
		"dns-policy": "mode: rule\n" + geoURLs + `
dns:
  enable: true
  nameserver: [1.1.1.1]
  nameserver-policy:
    geosite:cn: [223.5.5.5]
rules:
  - MATCH,REJECT
`,
		"fallback-filter": "mode: rule\n" + geoURLs + `
dns:
  enable: true
  nameserver: [1.1.1.1]
  fallback: [8.8.8.8]
  fallback-filter:
    geoip: true
    geoip-code: CN
rules:
  - MATCH,REJECT
`,
		"proxy-server-policy": "mode: rule\n" + geoURLs + `
dns:
  enable: true
  nameserver: [1.1.1.1]
  proxy-server-nameserver: [223.5.5.5]
  proxy-server-nameserver-policy:
    geosite:cn: [223.5.5.5]
rules:
  - MATCH,REJECT
`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			cfgPath := filepath.Join(dir, name+".yaml")
			writeFile(t, cfgPath, body)
			if _, err := Load(t.Context(), LoadOptions{
				ConfigPath: cfgPath,
				Offline:    true,
			}); err == nil || !strings.Contains(err.Error(), "offline mode") {
				t.Fatalf("expected offline geo error, got %v", err)
			}
		})
	}
	if hits.Load() != 0 {
		t.Fatalf("offline mode made %d HTTP requests", hits.Load())
	}

	t.Run("geoip lan allowed offline", func(t *testing.T) {
		cfgPath := filepath.Join(dir, "lan.yaml")
		writeFile(t, cfgPath, "mode: rule\n"+geoURLs+`
rules:
  - GEOIP,LAN,DIRECT,no-resolve
  - SRC-GEOIP,LAN,DIRECT
  - MATCH,REJECT
`)
		snap := loadSnapshot(t, LoadOptions{ConfigPath: cfgPath, Offline: true})
		res, err := snap.Eval(t.Context(), Query{IP: "192.168.1.10"})
		if err != nil {
			t.Fatalf("Eval: %v", err)
		}
		if res.FinalOutbound != "DIRECT" {
			t.Fatalf("want DIRECT for GEOIP,LAN, got %+v", res)
		}
	})
}

func TestHTTPFetchCachePoisoningSizeLimitAndProxy(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "cache")
	var payload atomic.Value
	payload.Store("payload:\n  - '+.initial.example'\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if scope := r.Header.Get("X-Scope"); scope != "" {
			_, _ = w.Write([]byte("payload:\n  - '+." + scope + ".example'\n"))
			return
		}
		_, _ = w.Write([]byte(payload.Load().(string)))
	}))
	defer srv.Close()

	ruleURL := srv.URL + "/rules.yaml"
	cachedFile := cachePath(cacheDir, ruleURL, nil)
	const validCache = "payload:\n  - '+.original.example'\n"
	writeFile(t, cachedFile, validCache)

	cfgPath := filepath.Join(dir, "http.yaml")
	writeFile(t, cfgPath, `
mode: rule
rule-providers:
  p:
    type: http
    behavior: domain
    format: yaml
    url: `+ruleURL+`
    size-limit: 64
rules:
  - RULE-SET,p,DIRECT
  - MATCH,REJECT
`)

	// Refreshing against HTML (with trailing newline) or empty body must fail
	// without overwriting the existing valid cache file.
	for name, badBody := range map[string]string{
		"html":  "<html>oops</html>\n",
		"empty": "",
	} {
		t.Run("refresh-rejects-"+name, func(t *testing.T) {
			payload.Store(badBody)
			if _, err := Load(t.Context(), LoadOptions{ConfigPath: cfgPath, CacheDir: cacheDir, ForceRefresh: true}); err == nil {
				t.Fatalf("expected error for %s payload", name)
			}
			got, err := os.ReadFile(cachedFile)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != validCache {
				t.Fatalf("cache was overwritten on failed refresh: got %q", string(got))
			}
		})
	}

	// Oversized payload must fail size-limit on fetch and on cache hit.
	payload.Store("payload:\n  - '+" + strings.Repeat(".a", 40) + ".example'\n")
	if _, err := Load(t.Context(), LoadOptions{ConfigPath: cfgPath, CacheDir: cacheDir, ForceRefresh: true}); err == nil || !strings.Contains(err.Error(), "size-limit") {
		t.Fatalf("expected size-limit error on fetch, got %v", err)
	}
	tightCfg := filepath.Join(dir, "tight.yaml")
	writeFile(t, tightCfg, `
mode: rule
rule-providers:
  p:
    type: http
    behavior: domain
    format: yaml
    url: `+ruleURL+`
    size-limit: 8
rules:
  - RULE-SET,p,DIRECT
  - MATCH,REJECT
`)
	if _, err := Load(t.Context(), LoadOptions{ConfigPath: tightCfg, CacheDir: cacheDir}); err == nil || !strings.Contains(err.Error(), "size-limit") {
		t.Fatalf("expected size-limit error on cache hit, got %v", err)
	}

	// Valid refresh succeeds and updates cache.
	payload.Store("payload:\n  - '+.ok.example'\n")
	snap := loadSnapshot(t, LoadOptions{ConfigPath: cfgPath, CacheDir: cacheDir, ForceRefresh: true})
	res, err := snap.Eval(t.Context(), Query{Host: "a.ok.example"})
	if err != nil {
		t.Fatalf("Eval: %v", err)
	}
	if res.FinalOutbound != "DIRECT" {
		t.Fatalf("want DIRECT, got %+v", res)
	}
	gotCache, err := os.ReadFile(cachedFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotCache) != "payload:\n  - '+.ok.example'\n" {
		t.Fatalf("unexpected updated cache: %q", string(gotCache))
	}

	// Same URL with different headers must not collide in cache.
	hdrCfg := func(scope string) string {
		p := filepath.Join(dir, "hdr-"+scope+".yaml")
		writeFile(t, p, `
mode: rule
rule-providers:
  p:
    type: http
    behavior: domain
    format: yaml
    url: `+ruleURL+`
    header:
      X-Scope: [`+scope+`]
rules:
  - RULE-SET,p,DIRECT
  - MATCH,REJECT
`)
		return p
	}
	snapA := loadSnapshot(t, LoadOptions{ConfigPath: hdrCfg("alpha"), CacheDir: cacheDir})
	snapB := loadSnapshot(t, LoadOptions{ConfigPath: hdrCfg("beta"), CacheDir: cacheDir})
	resA, err := snapA.Eval(t.Context(), Query{Host: "x.alpha.example"})
	if err != nil || resA.FinalOutbound != "DIRECT" {
		t.Fatalf("expected alpha match, got %+v err=%v", resA, err)
	}
	resB, err := snapB.Eval(t.Context(), Query{Host: "x.alpha.example"})
	if err != nil || resB.FinalOutbound != "REJECT" {
		t.Fatalf("expected beta not to reuse alpha cache, got %+v err=%v", resB, err)
	}

	// Non-empty proxy is rejected explicitly.
	proxyCfg := filepath.Join(dir, "proxy.yaml")
	writeFile(t, proxyCfg, `
mode: rule
rule-providers:
  p:
    type: http
    behavior: domain
    format: yaml
    proxy: MyProxy
    url: `+ruleURL+`
rules:
  - RULE-SET,p,DIRECT
  - MATCH,REJECT
`)
	if _, err := Load(t.Context(), LoadOptions{ConfigPath: proxyCfg, CacheDir: cacheDir}); err == nil || !strings.Contains(err.Error(), "proxy") {
		t.Fatalf("expected unsupported proxy error, got %v", err)
	}

	t.Run("header value order affects cache key", func(t *testing.T) {
		k1 := cachePath(cacheDir, ruleURL, map[string][]string{"X-Scope": {"a", "b"}})
		k2 := cachePath(cacheDir, ruleURL, map[string][]string{"X-Scope": {"b", "a"}})
		if k1 == k2 {
			t.Fatalf("expected distinct cache keys for ordered header values, both got %s", k1)
		}
	})

	t.Run("text domain provider rejects HTML login page", func(t *testing.T) {
		for _, ct := range []string{"text/html; charset=utf-8", "text/plain"} {
			htmlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", ct)
				_, _ = w.Write([]byte("<!doctype html>\n<html>\n<title>login</title>\n</html>\n"))
			}))
			defer htmlSrv.Close()

			url := htmlSrv.URL + "/domain.txt"
			cf := cachePath(cacheDir, url, nil)
			writeFile(t, cf, "+.keep.example\n")
			cfg := filepath.Join(dir, "text-html.yaml")
			writeFile(t, cfg, `
mode: rule
rule-providers:
  x:
    type: http
    behavior: domain
    format: text
    url: `+url+`
rules:
  - RULE-SET,x,DIRECT
  - MATCH,REJECT
`)
			if _, err := Load(t.Context(), LoadOptions{ConfigPath: cfg, CacheDir: cacheDir, ForceRefresh: true}); err == nil {
				t.Fatalf("expected HTML rejection for Content-Type %s", ct)
			}
			got, err := os.ReadFile(cf)
			if err != nil || string(got) != "+.keep.example\n" {
				t.Fatalf("cache corrupted for Content-Type %s: %q err=%v", ct, string(got), err)
			}
		}
	})
}

func TestEvalModesSelectorDNSAndPassRule(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "plain.txt"), "+.ads.example\n")
	cfgPath := filepath.Join(dir, "config.yaml")
	writeFile(t, cfgPath, `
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
  - name: Other
    type: select
    proxies: [DIRECT, REJECT]
  - name: Empty
    type: select
    use: [empty]
    filter: '^nomatch$'
  - name: PassSel
    type: select
    proxies: [PASS-RULE, REJECT]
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
    dns-bypass-domain-set: bypass-set
rule-providers:
  bypass-set:
    type: inline
    behavior: domain
    payload:
      - '+.fallback-bypass.example'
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
sub-rules:
  sub:
    - DOMAIN,pass.example,PassSel
    - DOMAIN,pass.example,DIRECT
rules:
  - DOMAIN-SUFFIX,ts.net,DIRECT
  - DOMAIN-SUFFIX,media.example,Media
  - SUB-RULE,(DOMAIN,pass.example),sub
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - RULE-SET,blocked-direct,DIRECT
  - RULE-SET,plain-text,REJECT
  - MATCH,Empty
`)

	snap := loadSnapshot(t, LoadOptions{ConfigPath: cfgPath, Offline: true})

	t.Run("dns-bypass-domain-set fallback does not select direct-nameserver", func(t *testing.T) {
		res, err := snap.Eval(t.Context(), Query{Host: "a.fallback-bypass.example"})
		if err != nil {
			t.Fatalf("Eval: %v", err)
		}
		if !res.DNSBypassEnabled || !res.DNSBypassDecided || !res.DNSBypassDirect {
			t.Fatalf("expected DNSBypassDirect=true via domain-set fallback, got %+v", res)
		}
		if res.DNSPolicy != "default" {
			t.Fatalf("expected DNSPolicy=default (not direct-nameserver), got %+v", res)
		}
	})

	t.Run("dns-bypass-domain-set alone without dns-bypass-rules", func(t *testing.T) {
		onlySetCfg := filepath.Join(dir, "only-set.yaml")
		writeFile(t, onlySetCfg, `
mode: rule
dns:
  enable: true
  ipv6: false
  listen: '0.0.0.0:1053'
  enhanced-mode: redir-host
  nameserver: ['1.1.1.1']
  direct-nameserver: ['127.0.0.1:53']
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
    dns-bypass-domain-set: bypass-set
rule-providers:
  bypass-set:
    type: inline
    behavior: domain
    payload:
      - '+.only-set.example'
rules:
  - MATCH,DIRECT
`)
		onlySetSnap := loadSnapshot(t, LoadOptions{ConfigPath: onlySetCfg, Offline: true})
		res, err := onlySetSnap.Eval(t.Context(), Query{Host: "a.only-set.example"})
		if err != nil {
			t.Fatalf("Eval: %v", err)
		}
		if !res.DNSBypassEnabled || !res.DNSBypassDecided || !res.DNSBypassDirect {
			t.Fatalf("expected DNSBypassDirect=true, got %+v", res)
		}
		if res.DNSPolicy != "default" {
			t.Fatalf("expected DNSPolicy=default, got %+v", res)
		}
	})

	t.Run("dns policy precedence", func(t *testing.T) {
		res, err := snap.Eval(t.Context(), Query{Host: "router.example.ts.net"})
		if err != nil {
			t.Fatalf("Eval: %v", err)
		}
		if !res.DNSBypassDirect || res.DNSPolicy != "+.ts.net" {
			t.Fatalf("unexpected ts.net result: %+v", res)
		}
	})

	t.Run("empty group reports COMPATIBLE", func(t *testing.T) {
		res, err := snap.Eval(t.Context(), Query{Host: "unknown.example"})
		if err != nil {
			t.Fatalf("Eval: %v", err)
		}
		if res.FinalOutbound != "COMPATIBLE" {
			t.Fatalf("want COMPATIBLE, got %q", res.FinalOutbound)
		}
	})

	t.Run("selector override restores on success and partial failure", func(t *testing.T) {
		resSel, err := snap.Eval(t.Context(), Query{
			Host:            "www.media.example",
			SelectOverrides: map[string]string{"Media": "Empty"},
		})
		if err != nil {
			t.Fatalf("Eval: %v", err)
		}
		if resSel.DNSBypassDirect {
			t.Fatalf("expected DNSBypassDirect=false when Media=Empty, got %+v", resSel)
		}
		// Partial failure: Media succeeds, Other fails; Media must roll back to DIRECT.
		if _, err := snap.Eval(t.Context(), Query{
			Host:            "www.media.example",
			SelectOverrides: map[string]string{"Media": "Empty", "Other": "NOPE"},
		}); err == nil {
			t.Fatal("expected error for invalid selector target")
		}
		resRestored, err := snap.Eval(t.Context(), Query{Host: "www.media.example"})
		if err != nil {
			t.Fatalf("Eval restored: %v", err)
		}
		if !resRestored.DNSBypassDirect || resRestored.DNSPolicy != "direct-nameserver" {
			t.Fatalf("expected selector state restored to DIRECT, got %+v", resRestored)
		}
	})

	t.Run("PASS-RULE continues sub-rule matching", func(t *testing.T) {
		res, err := snap.Eval(t.Context(), Query{Host: "pass.example"})
		if err != nil {
			t.Fatalf("Eval: %v", err)
		}
		if res.FinalOutbound != "DIRECT" {
			t.Fatalf("want DIRECT after PASS-RULE inside sub-rule, got %+v", res)
		}
	})

	t.Run("eval rejects invalid query inputs", func(t *testing.T) {
		for name, q := range map[string]Query{
			"empty":       {},
			"bad-ip":      {IP: "not-an-ip"},
			"bad-network": {Host: "a.example", Network: "icmp"},
		} {
			if _, err := snap.Eval(t.Context(), q); err == nil {
				t.Fatalf("expected error for invalid query %s", name)
			}
		}
	})

	t.Run("audit flags barrier and non-MRS provider", func(t *testing.T) {
		audit, err := snap.Audit(t.Context(), AuditOptions{})
		if err != nil {
			t.Fatalf("Audit: %v", err)
		}
		if audit.Summary.DNSBypassBlocked != 1 {
			t.Fatalf("want 1 blocked DIRECT rule, got %+v", audit.DNSBypass)
		}
		if audit.Summary.NonMRSProviders != 1 || audit.NonMRS[0].Name != "plain-text" {
			t.Fatalf("want plain-text flagged as non-MRS, got %+v", audit.NonMRS)
		}
	})

	t.Run("dns disabled skips resolver policy", func(t *testing.T) {
		noDNSCfg := filepath.Join(dir, "nodns.yaml")
		writeFile(t, noDNSCfg, `
mode: rule
dns:
  enable: false
rules:
  - MATCH,DIRECT
`)
		noDNSSnap := loadSnapshot(t, LoadOptions{ConfigPath: noDNSCfg, Offline: true})
		res, err := noDNSSnap.Eval(t.Context(), Query{Host: "a.example"})
		if err != nil {
			t.Fatalf("Eval: %v", err)
		}
		if res.DNSPolicy != "" {
			t.Fatalf("expected empty DNSPolicy when dns.enable=false, got %+v", res)
		}
	})

	t.Run("direct mode skips dns bypass barrier audit", func(t *testing.T) {
		directCfg := filepath.Join(dir, "direct.yaml")
		writeFile(t, directCfg, `
mode: direct
dns:
  enable: true
  ipv6: false
  listen: '0.0.0.0:1053'
  enhanced-mode: redir-host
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
  - IP-CIDR,192.0.2.0/24,DIRECT,no-resolve
  - DOMAIN-SUFFIX,after.example,DIRECT
  - MATCH,REJECT
`)
		directSnap := loadSnapshot(t, LoadOptions{ConfigPath: directCfg, Offline: true})
		dRes, err := directSnap.Eval(t.Context(), Query{Host: "anything.example"})
		if err != nil {
			t.Fatalf("Eval direct mode: %v", err)
		}
		if dRes.FinalOutbound != "DIRECT" || dRes.Match.RuleType != "MODE" {
			t.Fatalf("unexpected direct mode result: %+v", dRes)
		}
		audit, err := directSnap.Audit(t.Context(), AuditOptions{})
		if err != nil {
			t.Fatalf("Audit direct mode: %v", err)
		}
		if audit.DNSBypass != nil || audit.Summary.DNSBypassBlocked != 0 {
			t.Fatalf("expected DNS bypass audit skipped in direct mode, got %+v", audit.DNSBypass)
		}
	})

	t.Run("closed snapshot rejects Eval and Audit", func(t *testing.T) {
		tmpCfg := filepath.Join(dir, "closed.yaml")
		writeFile(t, tmpCfg, "mode: rule\nrules:\n  - MATCH,DIRECT\n")
		s, err := Load(t.Context(), LoadOptions{ConfigPath: tmpCfg, Offline: true})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Eval(t.Context(), Query{Host: "a.example"}); !errors.Is(err, errSnapshotClosed) {
			t.Fatalf("expected errSnapshotClosed from Eval, got %v", err)
		}
		if _, err := s.Audit(t.Context(), AuditOptions{}); !errors.Is(err, errSnapshotClosed) {
			t.Fatalf("expected errSnapshotClosed from Audit, got %v", err)
		}
	})
}

func TestAuditShadowingAndClassicalParity(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "flow.yaml"), "payload: [\"DOMAIN,flow.test\"]\n")
	writeFile(t, filepath.Join(dir, "mixed.yaml"), "payload:\n  - DOMAIN,ok.test\n  - BAD-RULE,foo\n  - DOMAIN,ok2.test\n")
	writeFile(t, filepath.Join(dir, "wildcard.yaml"), "payload:\n  - DOMAIN-WILDCARD,?.test\n")
	writeFile(t, filepath.Join(dir, "merged.yaml"), "payload:\n  - 192.0.2.0/25\n  - 192.0.2.128/25\n")
	writeFile(t, filepath.Join(dir, "srcips.yaml"), "payload:\n  - 198.51.100.0/24\n")

	cfgPath := filepath.Join(dir, "audit.yaml")
	writeFile(t, cfgPath, `
mode: rule
rule-providers:
  flow:
    type: file
    behavior: classical
    format: yaml
    path: ./flow.yaml
  mixed:
    type: file
    behavior: classical
    format: yaml
    path: ./mixed.yaml
  wildcard:
    type: file
    behavior: classical
    format: yaml
    path: ./wildcard.yaml
  merged:
    type: file
    behavior: ipcidr
    format: yaml
    path: ./merged.yaml
  srcips:
    type: file
    behavior: ipcidr
    format: yaml
    path: ./srcips.yaml
rules:
  - DOMAIN,same.example,DIRECT
  - DOMAIN,same.example,REJECT
  - DOMAIN,same.example,DIRECT
  - IP-CIDR,192.0.2.0/32,DIRECT,no-resolve
  - IP-CIDR,192.0.2.0/24,REJECT,no-resolve
  - IP-CIDR,192.0.2.1/32,DIRECT,no-resolve
  - RULE-SET,srcips,DIRECT,src
  - RULE-SET,flow,DIRECT
  - RULE-SET,mixed,DIRECT
  - RULE-SET,wildcard,DIRECT
  - RULE-SET,merged,DIRECT
  - MATCH,REJECT
  - DOMAIN-KEYWORD,unreachable,DIRECT
`)
	snap := loadSnapshot(t, LoadOptions{ConfigPath: cfgPath, Offline: true})

	// Flow-style YAML matches Mihomo behavior (0 loaded rules).
	res, err := snap.Eval(t.Context(), Query{Host: "flow.test"})
	if err != nil {
		t.Fatalf("Eval flow: %v", err)
	}
	if res.FinalOutbound != "REJECT" {
		t.Fatalf("expected flow-style classical rule to match nothing (REJECT), got %+v", res)
	}

	audit, err := snap.Audit(t.Context(), AuditOptions{})
	if err != nil {
		t.Fatalf("Audit: %v", err)
	}

	// Verify shadowing findings:
	// - rule[0] DIRECT shadows rule[1] REJECT (same.example), NOT rule[1] shadowing rule[2].
	// - rule[3] /32 does NOT shadow rule[4] /24; rule[4] /24 DOES shadow rule[5] /32.
	// - rule[11] MATCH,REJECT DOES shadow rule[12] DOMAIN-KEYWORD,unreachable,DIRECT.
	// - rule[6] RULE-SET,srcips,src is NOT shadowed by DstIP rules.
	pairs := make(map[[2]int]bool, len(audit.Shadowing))
	for _, f := range audit.Shadowing {
		pairs[[2]int{f.EarlierIndex, f.LaterIndex}] = true
	}
	if !pairs[[2]int{0, 1}] {
		t.Fatalf("expected rule[0] to shadow rule[1], got %+v", audit.Shadowing)
	}
	if pairs[[2]int{1, 2}] {
		t.Fatalf("unexpected false positive rule[1] shadowing rule[2]: %+v", audit.Shadowing)
	}
	if pairs[[2]int{3, 4}] {
		t.Fatalf("unexpected false positive /32 shadowing /24: %+v", audit.Shadowing)
	}
	if !pairs[[2]int{4, 5}] {
		t.Fatalf("expected /24 rule[4] to shadow /32 rule[5], got %+v", audit.Shadowing)
	}
	if !pairs[[2]int{11, 12}] {
		t.Fatalf("expected MATCH rule[11] to shadow rule[12], got %+v", audit.Shadowing)
	}
	for pair := range pairs {
		if pair[1] == 6 {
			t.Fatalf("unexpected shadowing on src rule[6]: %+v", audit.Shadowing)
		}
	}

	byName := make(map[string]ProviderMRSStatus, len(audit.NonMRS))
	for _, p := range audit.NonMRS {
		byName[p.Name] = p
	}
	if p := byName["flow"]; p.TotalRules != 0 {
		t.Fatalf("expected flow TotalRules=0 matching Mihomo, got %+v", p)
	}
	if p := byName["mixed"]; p.TotalRules != 3 || p.Classification != "has_unsupported" || p.TypeCounts["INVALID"] != 1 {
		t.Fatalf("expected mixed to report INVALID rule, got %+v", p)
	}
	if p := byName["wildcard"]; p.Classification != "has_unsupported" {
		t.Fatalf("expected wildcard ?.test classified as has_unsupported, got %+v", p)
	}
	if p := byName["merged"]; p.TotalRules != 2 {
		t.Fatalf("expected merged ipcidr TotalRules=2 from rp.Count(), got %+v", p)
	}

	t.Run("match does not hide earlier rule shadowing", func(t *testing.T) {
		p := filepath.Join(dir, "matched-shadow.yaml")
		writeFile(t, p, `
mode: rule
rules:
  - DOMAIN,a.test,DIRECT
  - MATCH,REJECT
  - DOMAIN,a.test,REJECT
`)
		s := loadSnapshot(t, LoadOptions{ConfigPath: p, Offline: true})
		rep, err := s.Audit(t.Context(), AuditOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Shadowing) != 1 || rep.Shadowing[0].EarlierIndex != 0 || rep.Shadowing[0].LaterIndex != 2 {
			t.Fatalf("expected (0,2) shadowing across MATCH, got %+v", rep.Shadowing)
		}
	})

	t.Run("endpoint-only IP set does not shadow full prefix", func(t *testing.T) {
		writeFile(t, filepath.Join(dir, "endpoints.yaml"), "payload:\n  - 192.0.2.0/32\n  - 192.0.2.255/32\n")
		p := filepath.Join(dir, "endpoints-cfg.yaml")
		writeFile(t, p, `
mode: rule
rule-providers:
  ep:
    type: file
    behavior: ipcidr
    format: yaml
    path: ./endpoints.yaml
rules:
  - RULE-SET,ep,DIRECT,no-resolve
  - IP-CIDR,192.0.2.0/24,REJECT,no-resolve
  - MATCH,DIRECT
`)
		s := loadSnapshot(t, LoadOptions{ConfigPath: p, Offline: true})
		rep, err := s.Audit(t.Context(), AuditOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Shadowing) != 0 {
			t.Fatalf("unexpected false positive endpoint shadowing: %+v", rep.Shadowing)
		}
	})

	t.Run("classical mixed src and dst IP direction", func(t *testing.T) {
		p := filepath.Join(dir, "classical-dir.yaml")
		writeFile(t, p, `
mode: rule
rule-providers:
  c:
    type: inline
    behavior: classical
    payload:
      - SRC-IP-CIDR,192.0.2.0/24
      - IP-CIDR,192.0.2.0/24
rules:
  - IP-CIDR,192.0.2.0/24,DIRECT,no-resolve
  - RULE-SET,c,REJECT
  - MATCH,DIRECT
`)
		s := loadSnapshot(t, LoadOptions{ConfigPath: p, Offline: true})
		rep, err := s.Audit(t.Context(), AuditOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Shadowing) != 1 || rep.Shadowing[0].Count != 1 {
			t.Fatalf("expected only dst IP-CIDR entry shadowed (count=1), got %+v", rep.Shadowing)
		}
	})

	t.Run("audit propagates unwrap depth error", func(t *testing.T) {
		var b strings.Builder
		b.WriteString("mode: rule\nproxy-groups:\n")
		for i := range 15 {
			b.WriteString("  - {name: s")
			b.WriteString(string(rune('a' + i)))
			b.WriteString(", type: select, proxies: [s")
			b.WriteString(string(rune('a' + i + 1)))
			b.WriteString("]}\n")
		}
		b.WriteString("  - {name: sp, type: select, proxies: [DIRECT]}\nrules:\n  - MATCH,sa\n")
		p := filepath.Join(dir, "deep.yaml")
		writeFile(t, p, b.String())
		s := loadSnapshot(t, LoadOptions{ConfigPath: p, Offline: true})
		if _, err := s.Audit(t.Context(), AuditOptions{}); err == nil || !strings.Contains(err.Error(), "unwrap depth exceeded") {
			t.Fatalf("expected unwrap depth error from Audit, got %v", err)
		}
	})

	t.Run("inline classical rejected rules reported", func(t *testing.T) {
		p := filepath.Join(dir, "inline-bad.yaml")
		writeFile(t, p, `
mode: rule
rule-providers:
  bad:
    type: inline
    behavior: classical
    payload:
      - BAD-RULE,foo
      - DOMAIN,ok.test
rules:
  - RULE-SET,bad,DIRECT
  - MATCH,REJECT
`)
		s := loadSnapshot(t, LoadOptions{ConfigPath: p, Offline: true})
		rep, err := s.Audit(t.Context(), AuditOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.NonMRS) != 1 || rep.NonMRS[0].Name != "bad" || rep.NonMRS[0].TypeCounts["INVALID"] != 1 {
			t.Fatalf("expected inline bad rule reported in NonMRS, got %+v", rep.NonMRS)
		}
	})

	t.Run("local file proxy provider initialized and null mapping rejected", func(t *testing.T) {
		writeFile(t, filepath.Join(dir, "proxies.yaml"), "proxies:\n  - {name: demo, type: direct}\n")
		p := filepath.Join(dir, "file-pp.yaml")
		writeFile(t, p, `
mode: rule
proxy-providers:
  p:
    type: file
    path: ./proxies.yaml
proxy-groups:
  - {name: g, type: select, use: [p]}
rules:
  - MATCH,g
`)
		s := loadSnapshot(t, LoadOptions{ConfigPath: p, Offline: true})
		res, err := s.Eval(t.Context(), Query{Host: "a.test"})
		if err != nil {
			t.Fatal(err)
		}
		if res.FinalOutbound != "DIRECT" {
			t.Fatalf("expected DIRECT from file proxy-provider, got %+v", res)
		}

		nullCfg := filepath.Join(dir, "null-pp.yaml")
		writeFile(t, nullCfg, "mode: rule\nproxy-providers:\n  foo: null\nrules:\n  - MATCH,DIRECT\n")
		if _, err := Load(t.Context(), LoadOptions{ConfigPath: nullCfg, Offline: true}); err == nil {
			t.Fatal("expected error for null proxy-provider mapping")
		}
	})

	t.Run("outer RULE-SET src flips inner classical IP direction", func(t *testing.T) {
		laterCfg := filepath.Join(dir, "src-later.yaml")
		writeFile(t, laterCfg, `
mode: rule
rule-providers:
  c:
    type: inline
    behavior: classical
    payload: ['IP-CIDR,192.0.2.0/24']
rules:
  - IP-CIDR,192.0.2.0/24,DIRECT,no-resolve
  - RULE-SET,c,REJECT,src
  - MATCH,DIRECT
`)
		s := loadSnapshot(t, LoadOptions{ConfigPath: laterCfg, Offline: true})
		rep, err := s.Audit(t.Context(), AuditOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Shadowing) != 0 {
			t.Fatalf("unexpected false positive on src-flipped classical rule-set: %+v", rep.Shadowing)
		}

		earlierCfg := filepath.Join(dir, "src-earlier.yaml")
		writeFile(t, earlierCfg, `
mode: rule
rule-providers:
  c:
    type: inline
    behavior: classical
    payload: ['IP-CIDR,192.0.2.0/24']
rules:
  - RULE-SET,c,REJECT,src
  - SRC-IP-CIDR,192.0.2.0/24,DIRECT
  - MATCH,DIRECT
`)
		s2 := loadSnapshot(t, LoadOptions{ConfigPath: earlierCfg, Offline: true})
		rep2, err := s2.Audit(t.Context(), AuditOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(rep2.Shadowing) != 1 || rep2.Shadowing[0].EarlierIndex != 0 || rep2.Shadowing[0].LaterIndex != 1 {
			t.Fatalf("expected (0,1) shadowing from src-flipped classical rule-set, got %+v", rep2.Shadowing)
		}
	})

	t.Run("double MATCH reports shadowing", func(t *testing.T) {
		p := filepath.Join(dir, "double-match.yaml")
		writeFile(t, p, "mode: rule\nrules:\n  - MATCH,REJECT\n  - MATCH,DIRECT\n")
		s := loadSnapshot(t, LoadOptions{ConfigPath: p, Offline: true})
		rep, err := s.Audit(t.Context(), AuditOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Shadowing) != 1 || rep.Shadowing[0].EarlierIndex != 0 || rep.Shadowing[0].LaterIndex != 1 {
			t.Fatalf("expected (0,1) shadowing for double MATCH, got %+v", rep.Shadowing)
		}
	})

	t.Run("MATCH without UDP does not shadow NETWORK udp", func(t *testing.T) {
		p := filepath.Join(dir, "match-udp.yaml")
		writeFile(t, p, `
mode: rule
proxy-groups:
  - {name: onlytcp, type: select, disable-udp: true, proxies: [DIRECT]}
rules:
  - MATCH,onlytcp
  - NETWORK,udp,REJECT
`)
		s := loadSnapshot(t, LoadOptions{ConfigPath: p, Offline: true})
		rep, err := s.Audit(t.Context(), AuditOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Shadowing) != 0 {
			t.Fatalf("unexpected shadowing by UDP-disabled MATCH: %+v", rep.Shadowing)
		}
	})

	t.Run("DOMAIN-REGEX does not claim full suffix coverage", func(t *testing.T) {
		p := filepath.Join(dir, "regex-suffix.yaml")
		writeFile(t, p, `
mode: rule
rules:
  - DOMAIN-REGEX,^([^.]+[.]){0,2}a[.]test$,REJECT
  - DOMAIN-SUFFIX,a.test,DIRECT
  - MATCH,REJECT
`)
		s := loadSnapshot(t, LoadOptions{ConfigPath: p, Offline: true})
		rep, err := s.Audit(t.Context(), AuditOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Shadowing) != 0 {
			t.Fatalf("unexpected shadowing by bounded DOMAIN-REGEX: %+v", rep.Shadowing)
		}
	})
}

func TestParseIntentsAndCheck(t *testing.T) {
	intentsYAML := `
direct-hosts:
  goal: Domestic hosts stay direct with DNS bypass.
  expect: &direct_exp
    final: DIRECT
    dns_bypass_direct: true
  hosts:
    - www.taobao.com
    - mclick.simba.taobao.com
" explicit-case ":
  goal: Anchor reuse and trimmed intent id work.
  cases:
    - name: lan-ip
      ip: 192.168.1.1
      expect: *direct_exp
`
	cases, err := ParseIntents([]byte(intentsYAML))
	if err != nil {
		t.Fatalf("ParseIntents: %v", err)
	}
	if len(cases) != 3 {
		t.Fatalf("want 3 expanded assertions, got %d", len(cases))
	}

	for name, bad := range map[string]string{
		"unknown-field": "a:\n  goal: test\n  bogus: true\n  hosts: [a.com]\n  expect:\n    final: DIRECT\n",
		"empty-expect":  "a:\n  goal: test\n  hosts: [a.com]\n  expect: {}\n",
		"no-probes":     "a:\n  goal: test\n",
		"bad-ip":        "a:\n  goal: test\n  cases:\n    - ip: not-an-ip\n      expect:\n        final: DIRECT\n",
		"multi-doc":     "a:\n  goal: test\n  hosts: [a.com]\n  expect:\n    final: DIRECT\n---\nb:\n  goal: second\n  hosts: [b.com]\n  expect:\n    final: REJECT\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseIntents([]byte(bad)); err == nil {
				t.Fatalf("expected error for %s", name)
			}
		})
	}

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cfg.yaml")
	writeFile(t, cfgPath, `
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
`)
	snap := loadSnapshot(t, LoadOptions{ConfigPath: cfgPath, Offline: true})

	// Remove the dns_bypass_direct check on pure-IP case (IP queries don't have a host).
	cases[2].Expect.DNSBypassDirect = nil
	report, err := snap.Check(t.Context(), cases, AuditOptions{})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if report.Total != 3 || report.Passed != 3 || report.Failed != 0 {
		t.Fatalf("unexpected check report: %+v", report)
	}
}

func TestInspectEvalBatchAndSearchProviders(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "inspect.yaml")
	writeFile(t, cfgPath, `
mode: rule
proxy-groups:
  - name: AI
    type: select
    proxies: [DIRECT, REJECT]
rule-providers:
  ai-domains:
    type: inline
    behavior: domain
    payload:
      - '+.openai.com'
  lan-ips:
    type: inline
    behavior: ipcidr
    payload:
      - 192.0.2.0/24
rules:
  - RULE-SET,ai-domains,AI
  - RULE-SET,lan-ips,DIRECT,no-resolve
  - MATCH,REJECT
`)
	snap := loadSnapshot(t, LoadOptions{ConfigPath: cfgPath, Offline: true})

	info, err := snap.Inspect(t.Context())
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if info.Mode != "rule" || info.TotalRules != 3 || len(info.RuleProviders) != 2 {
		t.Fatalf("unexpected SnapshotInfo: %+v", info)
	}
	var foundAI bool
	for _, g := range info.ProxyGroups {
		if g.Name == "AI" {
			foundAI = true
			if g.Type != "Selector" || g.Now != "DIRECT" || len(g.Options) != 2 {
				t.Fatalf("unexpected AI group info: %+v", g)
			}
		}
	}
	if !foundAI {
		t.Fatalf("AI group missing from Inspect: %+v", info.ProxyGroups)
	}

	results, err := snap.EvalBatch(t.Context(), []Query{
		{Host: "api.openai.com"},
		{Host: "api.openai.com", SelectOverrides: map[string]string{"AI": "REJECT"}},
		{Host: "api.openai.com"},
		{IP: "192.0.2.42"},
	})
	if err != nil {
		t.Fatalf("EvalBatch: %v", err)
	}
	if len(results) != 4 ||
		results[0].FinalOutbound != "DIRECT" ||
		results[1].FinalOutbound != "REJECT" ||
		results[2].FinalOutbound != "DIRECT" ||
		results[3].FinalOutbound != "DIRECT" {
		t.Fatalf("unexpected EvalBatch results: %+v", results)
	}

	// Partial select override failure must restore already-changed groups.
	if _, err := snap.Eval(t.Context(), Query{
		Host:            "api.openai.com",
		SelectOverrides: map[string]string{"AI": "REJECT", "MISSING": "DIRECT"},
	}); err == nil {
		t.Fatal("expected error for partial invalid select override")
	}
	afterErr, err := snap.Eval(t.Context(), Query{Host: "api.openai.com"})
	if err != nil {
		t.Fatalf("Eval after failed override: %v", err)
	}
	if afterErr.FinalOutbound != "DIRECT" {
		t.Fatalf("expected AI selector restored to DIRECT after partial override failure, got %+v", afterErr)
	}

	matches, err := snap.SearchProviders(t.Context(), "api.openai.com", "")
	if err != nil {
		t.Fatalf("SearchProviders domain: %v", err)
	}
	if len(matches) != 1 || matches[0].Name != "ai-domains" || len(matches[0].UsedByRules) != 1 ||
		matches[0].UsedByRules[0].Target != "AI" || !matches[0].UsedByRules[0].RuleMatches {
		t.Fatalf("unexpected domain SearchProviders: %+v", matches)
	}
	ipMatches, err := snap.SearchProviders(t.Context(), "", "192.0.2.9")
	if err != nil {
		t.Fatalf("SearchProviders ip: %v", err)
	}
	if len(ipMatches) != 1 || ipMatches[0].Name != "lan-ips" || len(ipMatches[0].UsedByRules) != 1 || !ipMatches[0].UsedByRules[0].RuleMatches {
		t.Fatalf("unexpected ip SearchProviders: %+v", ipMatches)
	}
	if _, err := snap.SearchProviders(t.Context(), "", ""); err == nil {
		t.Fatal("expected error for empty SearchProviders query")
	}

	// SearchProvidersBatch evaluates multiple probes under one call and rejects empty probes.
	batch, err := snap.SearchProvidersBatch(t.Context(), []ProviderProbe{
		{Host: "api.openai.com"},
		{IP: "192.0.2.9"},
	})
	if err != nil {
		t.Fatalf("SearchProvidersBatch: %v", err)
	}
	if len(batch) != 2 || len(batch[0].Matches) != 1 || batch[0].Matches[0].Name != "ai-domains" ||
		len(batch[1].Matches) != 1 || batch[1].Matches[0].Name != "lan-ips" {
		t.Fatalf("unexpected SearchProvidersBatch: %+v", batch)
	}
	if _, err := snap.SearchProvidersBatch(t.Context(), nil); err == nil {
		t.Fatal("expected error for empty SearchProvidersBatch probes")
	}
}

func TestInspectRulesDNSVerifyIntentsAndAuditCache(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "audit-cache.yaml")
	writeFile(t, cfgPath, `
mode: rule
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver:
    - 1.1.1.1
  direct-nameserver:
    - 223.5.5.5
  nameserver-policy:
    '+.cn.example': 223.5.5.5
rules:
  - DOMAIN-SUFFIX,shadow.example,DIRECT
  - DOMAIN,sub.shadow.example,REJECT
  - MATCH,DIRECT
`)
	snap := loadSnapshot(t, LoadOptions{ConfigPath: cfgPath, Offline: true})

	info, err := snap.Inspect(t.Context())
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if len(info.Rules) != 3 || info.Rules[0].Index != 0 || info.Rules[0].Target != "DIRECT" || info.Rules[2].Target != "DIRECT" {
		t.Fatalf("unexpected SnapshotInfo.Rules: %+v", info.Rules)
	}
	if info.DNS == nil || !info.DNS.Enable || info.DNS.EnhancedMode != "fake-ip" ||
		len(info.DNS.NameServers) != 1 || len(info.DNS.DirectNameServers) != 1 || len(info.DNS.Policies) != 1 {
		t.Fatalf("unexpected SnapshotInfo.DNS: %+v", info.DNS)
	}

	report, err := snap.VerifyIntents(t.Context(), []Assertion{
		{Name: "ok", Intent: "i", Query: Query{Host: "a.shadow.example"}, Expect: Expectation{Final: "DIRECT"}},
		{Name: "bad", Intent: "i", Query: Query{Host: "a.shadow.example"}, Expect: Expectation{Final: "REJECT"}},
	})
	if err != nil {
		t.Fatalf("VerifyIntents: %v", err)
	}
	if report.Total != 2 || report.Passed != 1 || report.Failed != 1 {
		t.Fatalf("unexpected IntentReport: %+v", report)
	}

	first, err := snap.Audit(t.Context(), AuditOptions{MaxSamples: 5})
	if err != nil {
		t.Fatalf("Audit first: %v", err)
	}
	if len(first.Shadowing) != 1 || len(first.Shadowing[0].Samples) != 1 {
		t.Fatalf("unexpected Audit report: %+v", first)
	}
	// Mutating the returned report must not corrupt the cached snapshot copy.
	first.Shadowing[0].Samples[0] = "mutated"
	second, err := snap.Audit(t.Context(), AuditOptions{MaxSamples: 5})
	if err != nil {
		t.Fatalf("Audit second: %v", err)
	}
	if second.Shadowing[0].Samples[0] == "mutated" {
		t.Fatalf("Audit cache leaked caller mutation: %+v", second.Shadowing[0].Samples)
	}

	// dns-bypass-domain-set alone must also report DNS.CaptureBypass = true in Inspect.
	onlySetCfg := filepath.Join(dir, "only-set-inspect.yaml")
	writeFile(t, onlySetCfg, `
mode: rule
dns:
  enable: true
  ipv6: false
  listen: '0.0.0.0:1053'
  enhanced-mode: redir-host
  nameserver: [1.1.1.1]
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
    dns-bypass-domain-set: bypass-set
rule-providers:
  bypass-set:
    type: inline
    behavior: domain
    payload:
      - '+.only-set.example'
rules:
  - MATCH,DIRECT
`)
	onlySetSnap := loadSnapshot(t, LoadOptions{ConfigPath: onlySetCfg, Offline: true})
	onlySetInfo, err := onlySetSnap.Inspect(t.Context())
	if err != nil {
		t.Fatalf("Inspect only-set: %v", err)
	}
	if onlySetInfo.DNS == nil || !onlySetInfo.DNS.CaptureBypass {
		t.Fatalf("expected DNS.CaptureBypass=true for dns-bypass-domain-set alone, got %+v", onlySetInfo.DNS)
	}
}

func TestSearchProvidersLogicRulesMetadataAndSourceDigests(t *testing.T) {
	dir := t.TempDir()
	provPath := filepath.Join(dir, "d.list")
	writeFile(t, provPath, "payload:\n  - '+.hash.example'\n")
	cfgPath := filepath.Join(dir, "search.yaml")
	writeFile(t, cfgPath, `
mode: rule
proxy-groups:
  - name: LB
    type: load-balance
    strategy: consistent-hashing
    proxies: [DIRECT, REJECT]
rule-providers:
  d:
    type: file
    behavior: domain
    path: d.list
  sub-dom:
    type: inline
    behavior: domain
    payload:
      - '+.sub.example'
  src-ips:
    type: inline
    behavior: ipcidr
    payload:
      - 198.51.100.0/24
sub-rules:
  child:
    - RULE-SET,sub-dom,REJECT
rules:
  - AND,((RULE-SET,d),(NETWORK,TCP)),LB
  - SUB-RULE,(RULE-SET,sub-dom),child
  - RULE-SET,src-ips,DIRECT,src
  - MATCH,DIRECT
`)
	snap := loadSnapshot(t, LoadOptions{ConfigPath: cfgPath, Offline: true})

	digests := snap.SourceDigests()
	var sawCfg, sawProv bool
	for _, d := range digests {
		if d.Path == cfgPath {
			sawCfg = true
		}
		if d.Path == provPath {
			sawProv = true
		}
	}
	if !sawCfg || !sawProv {
		t.Fatalf("SourceDigests() = %+v, want both %s and %s", digests, cfgPath, provPath)
	}

	// Consistent-hashing Final must match Eval for the same host metadata.
	evalRes, err := snap.Eval(t.Context(), Query{Host: "def.hash.example"})
	if err != nil {
		t.Fatalf("Eval: %v", err)
	}
	matches, err := snap.SearchProviders(t.Context(), "def.hash.example", "")
	if err != nil {
		t.Fatalf("SearchProviders: %v", err)
	}
	if len(matches) != 1 || matches[0].Name != "d" || len(matches[0].UsedByRules) != 1 {
		t.Fatalf("unexpected logic rule SearchProviders: %+v", matches)
	}
	ref := matches[0].UsedByRules[0]
	if ref.Target != "LB" || !ref.RuleMatches || ref.Final != evalRes.FinalOutbound {
		t.Fatalf("RuleRef = %+v, want Target=LB RuleMatches=true Final=%q", ref, evalRes.FinalOutbound)
	}

	// SUB-RULE must resolve the matched child rule's adapter rather than the sub-rule name.
	subMatches, err := snap.SearchProviders(t.Context(), "a.sub.example", "")
	if err != nil {
		t.Fatalf("SearchProviders sub-rule: %v", err)
	}
	if len(subMatches) != 1 || subMatches[0].Name != "sub-dom" || len(subMatches[0].UsedByRules) != 1 {
		t.Fatalf("unexpected SUB-RULE SearchProviders: %+v", subMatches)
	}
	subRef := subMatches[0].UsedByRules[0]
	if !subRef.RuleMatches || subRef.Target != "REJECT" || subRef.Final != "REJECT" {
		t.Fatalf("SUB-RULE RuleRef = %+v, want RuleMatches=true Target=REJECT Final=REJECT", subRef)
	}

	// A src rule-set matches the provider statically by DstIP probe, while RuleMatches stays false.
	srcMatches, err := snap.SearchProviders(t.Context(), "", "198.51.100.10")
	if err != nil {
		t.Fatalf("SearchProviders src: %v", err)
	}
	if len(srcMatches) != 1 || srcMatches[0].Name != "src-ips" || len(srcMatches[0].UsedByRules) != 1 || srcMatches[0].UsedByRules[0].RuleMatches {
		t.Fatalf("expected static src ref with RuleMatches=false, got %+v", srcMatches)
	}
}
