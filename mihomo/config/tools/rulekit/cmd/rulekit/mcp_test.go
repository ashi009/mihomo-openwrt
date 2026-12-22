package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ashi009/mihomo-openwrt/mihomo/config/tools/rulekit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type handlerRoundTripper struct{ handler http.Handler }

func (rt handlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.handler.ServeHTTP(rec, req)
	return rec.Result(), nil
}

func callToolJSON[T any](t *testing.T, session *mcp.ClientSession, name string, args map[string]any) T {
	t.Helper()
	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      name,
		Arguments: args,
	})
	if err != nil {
		t.Fatalf("CallTool(%s): %v", name, err)
	}
	if res.IsError {
		rawErr, _ := json.Marshal(res.Content)
		t.Fatalf("CallTool(%s) returned error result: %s", name, rawErr)
	}
	var out T
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatalf("marshal structured output for %s: %v", name, err)
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal structured output for %s: %v (raw=%s)", name, err, raw)
	}
	return out
}

func callToolExpectToolError(t *testing.T, session *mcp.ClientSession, name string, args map[string]any) {
	t.Helper()
	res, err := session.CallTool(t.Context(), &mcp.CallToolParams{
		Name:      name,
		Arguments: args,
	})
	if err != nil {
		t.Fatalf("CallTool(%s) returned RPC error instead of tool error: %v", name, err)
	}
	if res == nil || !res.IsError {
		t.Fatalf("expected IsError from CallTool(%s), got %+v", name, res)
	}
}

func connectInMemory(t *testing.T, svc *mcpService) *mcp.ClientSession {
	t.Helper()
	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	server := NewMCPServer(svc)
	done := make(chan error, 1)
	go func() {
		done <- server.Run(t.Context(), serverTransport)
	}()
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	session, err := client.Connect(t.Context(), clientTransport, nil)
	if err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	t.Cleanup(func() {
		_ = session.Close()
		<-done
	})
	return session
}

func TestMCPExposesCanonicalToolsOverHTTPAndInMemory(t *testing.T) {
	svc := newMCPService(rulekit.LoadOptions{Offline: true})
	t.Cleanup(func() {
		if err := svc.Close(); err != nil {
			t.Errorf("svc.Close: %v", err)
		}
	})

	wantTools := []string{"audit", "check_intents", "diff_configs", "eval", "load_config", "search_providers"}

	checkTools := func(t *testing.T, session *mcp.ClientSession, wantOpenWorld bool) {
		t.Helper()
		res, err := session.ListTools(t.Context(), nil)
		if err != nil {
			t.Fatalf("ListTools: %v", err)
		}
		var names []string
		for _, tool := range res.Tools {
			names = append(names, tool.Name)
			if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint {
				t.Fatalf("tool %s is not annotated read-only", tool.Name)
			}
			if tool.Annotations.OpenWorldHint == nil || *tool.Annotations.OpenWorldHint != wantOpenWorld {
				t.Fatalf("tool %s OpenWorldHint = %v, want %v", tool.Name, tool.Annotations.OpenWorldHint, wantOpenWorld)
			}
			if tool.OutputSchema != nil {
				t.Fatalf("tool %s unexpectedly advertises OutputSchema (%+v)", tool.Name, tool.OutputSchema)
			}
		}
		slices.Sort(names)
		if !slices.Equal(names, wantTools) {
			t.Fatalf("tools = %v, want %v", names, wantTools)
		}
	}

	t.Run("in-memory-offline", func(t *testing.T) {
		checkTools(t, connectInMemory(t, svc), false)
	})

	t.Run("in-memory-online", func(t *testing.T) {
		onlineSvc := newMCPService(rulekit.LoadOptions{Offline: false})
		t.Cleanup(func() { _ = onlineSvc.Close() })
		checkTools(t, connectInMemory(t, onlineSvc), true)
	})

	t.Run("streamable-http", func(t *testing.T) {
		handler := NewMCPHTTPHandler(svc)
		client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
		session, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{
			Endpoint:             "http://rulekit.test/mcp",
			HTTPClient:           &http.Client{Transport: handlerRoundTripper{handler: handler}},
			DisableStandaloneSSE: true,
		}, nil)
		if err != nil {
			t.Fatalf("HTTP client.Connect: %v", err)
		}
		t.Cleanup(func() { _ = session.Close() })
		checkTools(t, session, false)
	})
}

func TestMCPWorkflowAutoReloadAndErrors(t *testing.T) {
	dir := t.TempDir()
	baseCfg := filepath.Join(dir, "base.yaml")
	headCfg := filepath.Join(dir, "head.yaml")
	intentsPath := filepath.Join(dir, "intents.yaml")

	baseYAML := `
mode: rule
proxy-groups:
  - name: Media
    type: select
    proxies: [DIRECT, REJECT]
rule-providers:
  direct-set:
    type: inline
    behavior: domain
    payload:
      - '+.direct.example'
rules:
  - RULE-SET,direct-set,DIRECT
  - DOMAIN-SUFFIX,media.example,Media
  - DOMAIN-SUFFIX,shadow.example,DIRECT
  - DOMAIN,sub.shadow.example,REJECT
  - MATCH,REJECT
`
	headYAML := strings.Replace(baseYAML, "MATCH,REJECT", "DOMAIN,added.example,DIRECT\n  - MATCH,REJECT", 1)
	intentsYAML := `
direct-hosts:
  goal: direct.example stays direct.
  expect:
    final: DIRECT
  hosts:
    - a.direct.example
`
	for path, body := range map[string]string{
		baseCfg:     baseYAML,
		headCfg:     headYAML,
		intentsPath: intentsYAML,
	} {
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	svc := newMCPService(rulekit.LoadOptions{Offline: true})
	t.Cleanup(func() {
		if err := svc.Close(); err != nil {
			t.Errorf("svc.Close: %v", err)
		}
	})
	session := connectInMemory(t, svc)

	// Errors before any config is loaded.
	callToolExpectToolError(t, session, "eval", map[string]any{
		"queries": []map[string]any{{"host": "a.direct.example"}},
	})

	loaded := callToolJSON[LoadConfigOutput](t, session, "load_config", map[string]any{
		"config": baseCfg,
	})
	if loaded.Info.Mode != "rule" || len(loaded.Info.RuleProviders) != 1 || len(loaded.Info.ProxyGroups) == 0 || len(loaded.Info.Rules) != 5 {
		t.Fatalf("unexpected load_config output: %+v", loaded)
	}

	// Mutually exclusive flags / sources and offline-floor violations return tool errors.
	callToolExpectToolError(t, session, "load_config", map[string]any{
		"config":  baseCfg,
		"offline": true,
		"refresh": true,
	})
	callToolExpectToolError(t, session, "load_config", map[string]any{
		"config":  baseCfg,
		"offline": false,
	})
	callToolExpectToolError(t, session, "load_config", map[string]any{
		"config":  baseCfg,
		"refresh": true,
	})
	callToolExpectToolError(t, session, "check_intents", map[string]any{
		"intents_path": intentsPath,
		"intents_yaml": intentsYAML,
	})

	evalOut := callToolJSON[EvalOutput](t, session, "eval", map[string]any{
		"queries": []map[string]any{
			{"host": "a.direct.example"},
			{"host": "www.media.example", "select_overrides": map[string]string{"Media": "REJECT"}},
			{"host": "added.example"},
		},
	})
	if len(evalOut.Results) != 3 ||
		evalOut.Results[0].FinalOutbound != "DIRECT" ||
		evalOut.Results[1].FinalOutbound != "REJECT" ||
		evalOut.Results[2].FinalOutbound != "REJECT" {
		t.Fatalf("unexpected eval output: %+v", evalOut)
	}

	auditOut := callToolJSON[AuditOutput](t, session, "audit", map[string]any{})
	if auditOut.Audit.Summary.ShadowingPairs != 1 {
		t.Fatalf("want 1 shadowing pair, got %+v", auditOut.Audit.Summary)
	}

	checkFileOut := callToolJSON[CheckIntentsOutput](t, session, "check_intents", map[string]any{
		"intents_path": intentsPath,
	})
	checkInlineOut := callToolJSON[CheckIntentsOutput](t, session, "check_intents", map[string]any{
		"intents_yaml":  intentsYAML,
		"include_audit": true,
	})
	if checkFileOut.Report.Passed != 1 || checkFileOut.Report.Failed != 0 || checkFileOut.Audit != nil ||
		checkInlineOut.Report.Passed != 1 || checkInlineOut.Report.Failed != 0 ||
		checkInlineOut.Audit == nil || checkInlineOut.Audit.Summary.ShadowingPairs != 1 {
		t.Fatalf("unexpected check_intents outputs: file=%+v inline=%+v", checkFileOut, checkInlineOut)
	}

	searchOut := callToolJSON[SearchProvidersOutput](t, session, "search_providers", map[string]any{
		"host": "sub.direct.example",
	})
	if len(searchOut.Results) != 1 || len(searchOut.Results[0].Matches) != 1 || searchOut.Results[0].Matches[0].Name != "direct-set" {
		t.Fatalf("unexpected search_providers output: %+v", searchOut)
	}
	batchSearch := callToolJSON[SearchProvidersOutput](t, session, "search_providers", map[string]any{
		"probes": []map[string]any{
			{"host": "sub.direct.example"},
			{"host": "miss.example"},
		},
	})
	if len(batchSearch.Results) != 2 || len(batchSearch.Results[0].Matches) != 1 || len(batchSearch.Results[1].Matches) != 0 {
		t.Fatalf("unexpected batch search_providers output: %+v", batchSearch)
	}
	callToolExpectToolError(t, session, "search_providers", map[string]any{})
	callToolExpectToolError(t, session, "search_providers", map[string]any{
		"host":   "sub.direct.example",
		"probes": []map[string]any{{"host": "sub.direct.example"}},
	})

	diffOut := callToolJSON[DiffConfigsOutput](t, session, "diff_configs", map[string]any{
		"base_config": baseCfg,
		"head_config": headCfg,
		"queries": []map[string]any{
			{"host": "a.direct.example"},
			{"host": "added.example"},
		},
	})
	if diffOut.TotalQueries != 2 || diffOut.UnchangedCount != 1 || len(diffOut.Changes) != 1 ||
		diffOut.BaseAuditSummary != nil || diffOut.HeadAuditSummary != nil {
		t.Fatalf("unexpected diff_configs output: %+v", diffOut)
	}
	if diffOut.Changes[0].Query.Host != "added.example" {
		t.Fatalf("unexpected query diff: %+v", diffOut.Changes[0])
	}
	var sawFinalChange bool
	for _, ch := range diffOut.Changes[0].Changes {
		if ch.Field == "final" && ch.Base == "REJECT" && ch.Head == "DIRECT" {
			sawFinalChange = true
		}
	}
	if !sawFinalChange {
		t.Fatalf("expected final REJECT->DIRECT change, got %+v", diffOut.Changes[0].Changes)
	}

	// Reusing the warm snapshot inside diff_configs must leave it open for subsequent tools.
	afterDiff := callToolJSON[EvalOutput](t, session, "eval", map[string]any{
		"queries": []map[string]any{{"host": "a.direct.example"}},
	})
	if afterDiff.ConfigPath != baseCfg || afterDiff.Results[0].FinalOutbound != "DIRECT" {
		t.Fatalf("expected warm snapshot intact after diff_configs, got %+v", afterDiff)
	}

	diffWithAudit := callToolJSON[DiffConfigsOutput](t, session, "diff_configs", map[string]any{
		"base_config":   baseCfg,
		"head_config":   headCfg,
		"include_audit": true,
		"queries":       []map[string]any{{"host": "a.direct.example"}},
	})
	if diffWithAudit.BaseAuditSummary == nil || diffWithAudit.HeadAuditSummary == nil ||
		diffWithAudit.BaseAuditSummary.ShadowingPairs != 1 {
		t.Fatalf("expected audit summaries when include_audit=true, got %+v", diffWithAudit)
	}

	// Updating baseCfg on disk triggers automatic snapshot reload on next tool call.
	if err := os.WriteFile(baseCfg, []byte(headYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(baseCfg, future, future); err != nil {
		t.Fatal(err)
	}
	reloaded := callToolJSON[EvalOutput](t, session, "eval", map[string]any{
		"queries": []map[string]any{{"host": "added.example"}},
	})
	if reloaded.Results[0].FinalOutbound != "DIRECT" {
		t.Fatalf("expected auto-reload to route added.example to DIRECT, got %+v", reloaded.Results[0])
	}
}

func TestMCPHotReloadSameLengthMtimeAndLocalProvider(t *testing.T) {
	dir := t.TempDir()
	provPath := filepath.Join(dir, "list.yaml")
	cfgPath := filepath.Join(dir, "cfg.yaml")

	if err := os.WriteFile(provPath, []byte("payload:\n  - '+.one.example'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfgA := "mode: rule\nrule-providers:\n  p:\n    type: file\n    behavior: domain\n    path: list.yaml\nrules:\n  - RULE-SET,p,DIRECT\n  - MATCH,DIRECT\n"
	cfgB := "mode: rule\nrule-providers:\n  p:\n    type: file\n    behavior: domain\n    path: list.yaml\nrules:\n  - RULE-SET,p,DIRECT\n  - MATCH,REJECT\n"
	if len(cfgA) != len(cfgB) {
		t.Fatalf("expected equal length configs (%d vs %d)", len(cfgA), len(cfgB))
	}
	if err := os.WriteFile(cfgPath, []byte(cfgA), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	origMod := info.ModTime()

	svc := newMCPService(rulekit.LoadOptions{ConfigPath: cfgPath, Offline: true})
	t.Cleanup(func() { _ = svc.Close() })
	session := connectInMemory(t, svc)

	r1 := callToolJSON[EvalOutput](t, session, "eval", map[string]any{
		"queries": []map[string]any{{"host": "miss.example"}},
	})
	if r1.Results[0].FinalOutbound != "DIRECT" {
		t.Fatalf("want DIRECT, got %+v", r1.Results[0])
	}

	// Same-length change with preserved mtime must still reload.
	if err := os.WriteFile(cfgPath, []byte(cfgB), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(cfgPath, origMod, origMod); err != nil {
		t.Fatal(err)
	}
	r2 := callToolJSON[EvalOutput](t, session, "eval", map[string]any{
		"queries": []map[string]any{{"host": "miss.example"}},
	})
	if r2.Results[0].FinalOutbound != "REJECT" {
		t.Fatalf("expected same-length preserved-mtime edit to reload to REJECT, got %+v", r2.Results[0])
	}

	// Editing the local rule-provider file alone must also trigger reload.
	if err := os.WriteFile(provPath, []byte("payload:\n  - '+.two.example'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r3 := callToolJSON[EvalOutput](t, session, "eval", map[string]any{
		"queries": []map[string]any{{"host": "two.example"}},
	})
	if r3.Results[0].FinalOutbound != "DIRECT" {
		t.Fatalf("expected local provider edit to reload and route two.example to DIRECT, got %+v", r3.Results[0])
	}
}

func TestMCPHTTPOriginIsolationAndListenValidation(t *testing.T) {
	if err := validateListenAddr("0.0.0.0:8080", false); err == nil {
		t.Fatal("expected non-loopback address to fail without allowRemote")
	}
	if err := validateListenAddr("[::]:8080", false); err == nil {
		t.Fatal("expected wildcard IPv6 address to fail without allowRemote")
	}
	if err := validateListenAddr("0.0.0.0:8080", true); err != nil {
		t.Fatalf("expected non-loopback address allowed with allowRemote: %v", err)
	}
	for _, addr := range []string{"127.0.0.1:0", "localhost:8080", "[::1]:8080"} {
		if err := validateListenAddr(addr, false); err != nil {
			t.Fatalf("expected loopback %s allowed: %v", addr, err)
		}
	}

	dir := t.TempDir()
	defaultOvDir := filepath.Join(dir, "default-ov")
	altOvDir := filepath.Join(dir, "alt-ov")
	for d, body := range map[string]string{
		defaultOvDir: "payload:\n  - '+.direct.example'\n",
		altOvDir:     "payload:\n  - '+.reject.example'\n",
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "rules.yaml"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cfgA := filepath.Join(dir, "a.yaml")
	cfgB := filepath.Join(dir, "b.yaml")
	if err := os.WriteFile(cfgA, []byte("mode: rule\nrule-providers:\n  p:\n    type: http\n    behavior: domain\n    url: https://rules.test/rules.yaml\nrules:\n  - RULE-SET,p,REJECT\n  - MATCH,DIRECT\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgB, []byte("mode: rule\nrules:\n  - MATCH,REJECT\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	svc := newMCPService(rulekit.LoadOptions{
		ConfigPath: cfgA,
		Offline:    true,
		Overrides: []rulekit.URLOverride{
			{Prefix: "https://rules.test/", Dir: defaultOvDir},
			{Prefix: "https://rules.test/", Dir: altOvDir},
		},
	})
	t.Cleanup(func() { _ = svc.Close() })
	handler := NewMCPHTTPHandler(svc)

	for _, tc := range []struct {
		origin string
		want   int
	}{
		{"https://evil.example", http.StatusForbidden},
		{"null", http.StatusForbidden},
		{"http://localhost:5173", http.StatusForbidden},
		{"https://127.0.0.1:8080", http.StatusForbidden},
		{"http://127.0.0.1:8080", http.StatusOK},
		{"", http.StatusOK},
	} {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/mcp", bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if tc.origin != "" {
			req.Header.Set("Origin", tc.origin)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("Origin=%q status=%d, want %d (body=%s)", tc.origin, rec.Code, tc.want, rec.Body.String())
		}
	}

	// Stateless HTTP calls must not mutate the default config for other clients.
	connect := func() *mcp.ClientSession {
		client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
		s, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{
			Endpoint:             "http://127.0.0.1:8080/mcp",
			HTTPClient:           &http.Client{Transport: handlerRoundTripper{handler: handler}},
			DisableStandaloneSSE: true,
		}, nil)
		if err != nil {
			t.Fatalf("HTTP Connect: %v", err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	clientA := connect()
	clientB := connect()

	outB := callToolJSON[LoadConfigOutput](t, clientB, "load_config", map[string]any{"config": cfgB})
	if outB.ConfigPath != cfgB {
		t.Fatalf("clientB loaded %s, want %s", outB.ConfigPath, cfgB)
	}
	outA := callToolJSON[EvalOutput](t, clientA, "eval", map[string]any{
		"queries": []map[string]any{{"host": "any.example"}},
	})
	if outA.ConfigPath != cfgA || outA.Results[0].FinalOutbound != "DIRECT" {
		t.Fatalf("expected clientA to stay on default %s (DIRECT), got %+v", cfgA, outA)
	}

	// Custom overrides passed by clientB on cfgA must not poison clientA's default options for cfgA.
	callToolJSON[LoadConfigOutput](t, clientB, "load_config", map[string]any{
		"config":    cfgA,
		"overrides": []string{"https://rules.test/=" + altOvDir},
	})
	outAAfterOverride := callToolJSON[EvalOutput](t, clientA, "eval", map[string]any{
		"queries": []map[string]any{{"host": "reject.example"}},
	})
	if outAAfterOverride.ConfigPath != cfgA || outAAfterOverride.Results[0].FinalOutbound != "DIRECT" {
		t.Fatalf("expected clientA default overrides to route reject.example DIRECT, got %+v", outAAfterOverride)
	}

	// Duplicate-prefix override order must be preserved in the cache key.
	callToolJSON[LoadConfigOutput](t, clientB, "load_config", map[string]any{
		"config": cfgA,
		"overrides": []string{
			"https://rules.test/=" + altOvDir,
			"https://rules.test/=" + defaultOvDir,
		},
	})
	outAAfterDup := callToolJSON[EvalOutput](t, clientA, "eval", map[string]any{
		"queries": []map[string]any{{"host": "reject.example"}},
	})
	if outAAfterDup.Results[0].FinalOutbound != "DIRECT" {
		t.Fatalf("expected default override order to keep reject.example DIRECT, got %+v", outAAfterDup)
	}
}

func TestMCPStdioKeepsPinnedOverridesAndConcurrentEditReloads(t *testing.T) {
	dir := t.TempDir()
	defaultOvDir := filepath.Join(dir, "default-ov")
	altOvDir := filepath.Join(dir, "alt-ov")
	for d, body := range map[string]string{
		defaultOvDir: "payload:\n  - '+.direct.example'\n",
		altOvDir:     "payload:\n  - '+.reject.example'\n",
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "rules.yaml"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cfgA := filepath.Join(dir, "a.yaml")
	cfgB := filepath.Join(dir, "b.yaml")
	if err := os.WriteFile(cfgA, []byte("mode: rule\nrule-providers:\n  p:\n    type: http\n    behavior: domain\n    url: https://rules.test/rules.yaml\nrules:\n  - RULE-SET,p,REJECT\n  - MATCH,DIRECT\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgB, []byte("mode: rule\nrules:\n  - MATCH,DIRECT\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	svc := newMCPService(rulekit.LoadOptions{
		Offline:   true,
		Overrides: []rulekit.URLOverride{{Prefix: "https://rules.test/", Dir: defaultOvDir}},
	})
	t.Cleanup(func() { _ = svc.Close() })
	session := connectInMemory(t, svc)

	callToolJSON[LoadConfigOutput](t, session, "load_config", map[string]any{
		"config":    cfgA,
		"overrides": []string{"https://rules.test/=" + altOvDir},
	})
	// Evaluating cfgB evicts cfgA from the active cache but must not lose cfgA's pinned overrides.
	callToolJSON[EvalOutput](t, session, "eval", map[string]any{
		"config":  cfgB,
		"queries": []map[string]any{{"host": "any.example"}},
	})
	afterReturn := callToolJSON[EvalOutput](t, session, "eval", map[string]any{
		"queries": []map[string]any{{"host": "reject.example"}},
	})
	if afterReturn.ConfigPath != cfgA || afterReturn.Results[0].FinalOutbound != "REJECT" {
		t.Fatalf("expected pinned overrides on %s to route reject.example REJECT, got %+v", cfgA, afterReturn)
	}

	// Editing the config while a provider fetch is in flight must trigger reload on the next eval.
	editDir := t.TempDir()
	editCfg := filepath.Join(editDir, "edit.yaml")
	edited := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-edited:
		case <-r.Context().Done():
			return
		}
		_, _ = w.Write([]byte("payload:\n  - '+.slow.example'\n"))
	}))
	defer srv.Close()

	cfgBefore := "mode: rule\nrule-providers:\n  p:\n    type: http\n    behavior: domain\n    url: " + srv.URL + "/p.yaml\nrules:\n  - RULE-SET,p,DIRECT\n  - MATCH,DIRECT\n"
	cfgAfter := "mode: rule\nrule-providers:\n  p:\n    type: http\n    behavior: domain\n    url: " + srv.URL + "/p.yaml\nrules:\n  - RULE-SET,p,DIRECT\n  - MATCH,REJECT\n"
	if err := os.WriteFile(editCfg, []byte(cfgBefore), 0o644); err != nil {
		t.Fatal(err)
	}

	svc2 := newMCPService(rulekit.LoadOptions{CacheDir: filepath.Join(editDir, "cache")})
	t.Cleanup(func() { _ = svc2.Close() })
	loadDone := make(chan error, 1)
	go func() {
		_, err := svc2.LoadConfig(t.Context(), LoadConfigInput{Config: editCfg})
		loadDone <- err
	}()
	time.Sleep(50 * time.Millisecond)
	if err := os.WriteFile(editCfg, []byte(cfgAfter), 0o644); err != nil {
		close(edited)
		t.Fatal(err)
	}
	close(edited)
	if err := <-loadDone; err != nil {
		t.Fatalf("LoadConfig during concurrent edit: %v", err)
	}
	nextEval, err := svc2.Eval(t.Context(), EvalInput{
		Queries: []rulekit.Query{{Host: "miss.example"}},
	})
	if err != nil {
		t.Fatalf("Eval after concurrent edit: %v", err)
	}
	if nextEval.Results[0].FinalOutbound != "REJECT" {
		t.Fatalf("expected concurrent edit to trigger reload to REJECT, got %+v", nextEval.Results[0])
	}
}

func TestMCPDiffConfigsCatchesDNSChanges(t *testing.T) {
	dir := t.TempDir()
	baseCfg := filepath.Join(dir, "base.yaml")
	headCfg := filepath.Join(dir, "head.yaml")
	baseYAML := `
mode: rule
dns:
  enable: true
  listen: :1053
  enhanced-mode: redir-host
  nameserver:
    - 1.1.1.1
rules:
  - MATCH,DIRECT
`
	headYAML := `
mode: rule
dns:
  enable: true
  ipv6: false
  listen: '0.0.0.0:1053'
  enhanced-mode: redir-host
  nameserver:
    - 9.9.9.9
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
  - MATCH,DIRECT
`
	if err := os.WriteFile(baseCfg, []byte(baseYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(headCfg, []byte(headYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	svc := newMCPService(rulekit.LoadOptions{Offline: true})
	t.Cleanup(func() { _ = svc.Close() })
	session := connectInMemory(t, svc)

	diffOut := callToolJSON[DiffConfigsOutput](t, session, "diff_configs", map[string]any{
		"base_config": baseCfg,
		"head_config": headCfg,
		"queries":     []map[string]any{{"host": "example.com"}},
	})
	if diffOut.UnchangedCount != 0 || len(diffOut.Changes) != 1 {
		t.Fatalf("expected DNS change to be reported, got %+v", diffOut)
	}
	var sawDNSServers, sawDNSBypass bool
	for _, ch := range diffOut.Changes[0].Changes {
		switch ch.Field {
		case "dns_servers":
			sawDNSServers = true
		case "dns_bypass_enabled":
			sawDNSBypass = true
		}
	}
	if !sawDNSServers || !sawDNSBypass {
		t.Fatalf("Changes = %+v, want dns_servers and dns_bypass_enabled", diffOut.Changes[0].Changes)
	}
}

func TestMCPDiffConfigsInvalidatesCachedHTTPProvider(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "cache")
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	rawURL := "https://rules.test/rules.yaml"
	cfgA := filepath.Join(dir, "a.yaml")
	cfgB := filepath.Join(dir, "b.yaml")
	body := "mode: rule\nrule-providers:\n  p:\n    type: http\n    behavior: domain\n    url: " + rawURL + "\nrules:\n  - RULE-SET,p,DIRECT\n  - MATCH,REJECT\n"
	if err := os.WriteFile(cfgA, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgB, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	// Pre-populate cache file matching rulekit's cache key convention.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("payload:\n  - '+.one.example'\n"))
	}))
	defer srv.Close()
	body = strings.ReplaceAll(body, rawURL, srv.URL+"/rules.yaml")
	if err := os.WriteFile(cfgA, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgB, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	svc := newMCPService(rulekit.LoadOptions{CacheDir: cacheDir})
	t.Cleanup(func() { _ = svc.Close() })
	session := connectInMemory(t, svc)

	callToolJSON[LoadConfigOutput](t, session, "load_config", map[string]any{"config": cfgA})

	entries, err := os.ReadDir(cacheDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected 1 cached file, got entries=%v err=%v", entries, err)
	}
	cachedFile := filepath.Join(cacheDir, entries[0].Name())
	if err := os.WriteFile(cachedFile, []byte("payload:\n  - '+.two.example'\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	diffOut := callToolJSON[DiffConfigsOutput](t, session, "diff_configs", map[string]any{
		"base_config": cfgA,
		"head_config": cfgB,
		"queries":     []map[string]any{{"host": "one.example"}},
	})
	if diffOut.UnchangedCount != 1 || len(diffOut.Changes) != 0 {
		t.Fatalf("identical configs produced false-positive diff after cache edit: %+v", diffOut)
	}
}

func TestMCPTimeoutAndCloseCancelSlowLoad(t *testing.T) {
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(3 * time.Second):
			_, _ = w.Write([]byte("payload:\n  - '+.slow.example'\n"))
		case <-r.Context().Done():
		}
	}))
	defer slowSrv.Close()

	dir := t.TempDir()
	cfgA := filepath.Join(dir, "a.yaml")
	cfgB := filepath.Join(dir, "b.yaml")
	if err := os.WriteFile(cfgA, []byte("mode: rule\nrules:\n  - MATCH,DIRECT\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfgBYAML := "mode: rule\nrule-providers:\n  slow:\n    type: http\n    behavior: domain\n    url: " + slowSrv.URL + "/slow.yaml\nrules:\n  - RULE-SET,slow,REJECT\n  - MATCH,REJECT\n"
	if err := os.WriteFile(cfgB, []byte(cfgBYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	svc := newMCPService(rulekit.LoadOptions{ConfigPath: cfgA, CacheDir: filepath.Join(dir, "cache")})
	svc.callTimeout = 150 * time.Millisecond
	t.Cleanup(func() { _ = svc.Close() })
	session := connectInMemory(t, svc)

	initial := callToolJSON[EvalOutput](t, session, "eval", map[string]any{
		"queries": []map[string]any{{"host": "x.example"}},
	})
	if initial.Results[0].FinalOutbound != "DIRECT" {
		t.Fatalf("want initial DIRECT, got %+v", initial.Results[0])
	}

	callToolExpectToolError(t, session, "load_config", map[string]any{"config": cfgB})
	after := callToolJSON[EvalOutput](t, session, "eval", map[string]any{
		"queries": []map[string]any{{"host": "x.example"}},
	})
	if after.ConfigPath != cfgA || after.Results[0].FinalOutbound != "DIRECT" {
		t.Fatalf("timed-out load_config replaced active snapshot: %+v", after)
	}

	// Close() must cancel an in-flight slow load promptly instead of waiting 3s.
	svc2 := newMCPService(rulekit.LoadOptions{CacheDir: filepath.Join(dir, "cache2")})
	done := make(chan error, 1)
	go func() {
		_, err := svc2.LoadConfig(t.Context(), LoadConfigInput{Config: cfgB})
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	if err := svc2.Close(); err != nil {
		t.Fatalf("svc2.Close: %v", err)
	}
	if err := <-done; err == nil {
		t.Fatal("expected canceled error from in-flight LoadConfig")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("Close() took %v, expected prompt cancellation", elapsed)
	}
}
