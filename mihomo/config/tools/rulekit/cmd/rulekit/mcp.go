package main

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ashi009/mihomo-openwrt/mihomo/config/tools/rulekit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	mcpVersion             = "0.1.0"
	defaultCallTimeout     = 55 * time.Second
	maxMCPRequestBodyBytes = 4 << 20
)

// mcpService holds the warm rulekit.Snapshot cache and default load options
// shared across all MCP tool handlers.
type mcpService struct {
	defaults    rulekit.LoadOptions
	callTimeout time.Duration
	errOut      io.Writer

	baseCtx context.Context
	cancel  context.CancelFunc

	mu            sync.Mutex
	closed        bool
	defaultPath   string
	hasPinnedOpts bool
	pinnedOpts    rulekit.LoadOptions
	active        *rulekit.Snapshot
	activePath    string
	activeOptsKey string
}

func newMCPService(defaults rulekit.LoadOptions) *mcpService {
	baseCtx, cancel := context.WithCancel(context.Background())
	return &mcpService{
		defaults:    defaults,
		callTimeout: defaultCallTimeout,
		errOut:      os.Stderr,
		baseCtx:     baseCtx,
		cancel:      cancel,
		defaultPath: defaults.ConfigPath,
	}
}

func (s *mcpService) Close() error {
	s.cancel()
	s.mu.Lock()
	s.closed = true
	s.hasPinnedOpts = false
	snap := s.active
	s.active = nil
	s.activePath = ""
	s.activeOptsKey = ""
	s.mu.Unlock()
	return snap.Close()
}

func (s *mcpService) logCloseError(path string, err error) {
	if s.errOut != nil {
		_, _ = fmt.Fprintf(s.errOut, "rulekit mcp: close evicted snapshot %s: %v\n", path, err)
	}
}

func (s *mcpService) toolContext(ctx context.Context) (context.Context, context.CancelFunc) {
	timeout := s.callTimeout
	if timeout <= 0 {
		timeout = defaultCallTimeout
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	stop := context.AfterFunc(s.baseCtx, cancel)
	return callCtx, func() {
		stop()
		cancel()
	}
}

func resolveMaxSamples(in *int) (int, error) {
	maxSamples := rulekit.DefaultMaxSamples
	if in != nil {
		maxSamples = *in
	}
	if maxSamples < 0 {
		return 0, fmt.Errorf("max_samples must be >= 0 (got %d)", maxSamples)
	}
	return maxSamples, nil
}

func loadOptionsKey(opts rulekit.LoadOptions) string {
	var b strings.Builder
	b.WriteString(opts.CacheDir)
	b.WriteByte(0)
	if opts.Offline {
		b.WriteByte('1')
	} else {
		b.WriteByte('0')
	}
	b.WriteByte(0)
	// Preserve override order because matchURLOverride gives precedence to the first matching prefix.
	for _, ov := range opts.Overrides {
		b.WriteString(ov.Prefix)
		b.WriteByte(0)
		b.WriteString(ov.Dir)
		b.WriteByte(0)
	}
	return b.String()
}

func hashFile(path string) (sum [sha256.Size]byte, err error) {
	f, err := os.Open(path)
	if err != nil {
		return sum, err
	}
	defer func() {
		err = errors.Join(err, f.Close())
	}()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return sum, err
	}
	h.Sum(sum[:0])
	return sum, nil
}

func sourcesUnchanged(digests []rulekit.SourceDigest) bool {
	for _, d := range digests {
		sum, err := hashFile(d.Path)
		if err != nil || sum != d.SHA256 {
			return false
		}
	}
	return true
}

func (s *mcpService) buildLoadOptions(cfgPath, cacheDir string, rawOverrides []string, offline, refresh *bool) (rulekit.LoadOptions, string, error) {
	if s.defaults.Offline && offline != nil && !*offline {
		return rulekit.LoadOptions{}, "", errors.New("offline mode is enforced by server startup flag --offline")
	}
	absCfg, err := filepath.Abs(cfgPath)
	if err != nil {
		return rulekit.LoadOptions{}, "", err
	}
	opts := s.defaults
	opts.ConfigPath = absCfg
	if cacheDir != "" {
		opts.CacheDir = cacheDir
	}
	if len(rawOverrides) > 0 {
		overrides, err := parseOverrides(rawOverrides)
		if err != nil {
			return rulekit.LoadOptions{}, "", err
		}
		opts.Overrides = overrides
	}
	if offline != nil {
		opts.Offline = *offline
	}
	if refresh != nil {
		opts.ForceRefresh = *refresh
	}
	if opts.Offline && opts.ForceRefresh {
		return rulekit.LoadOptions{}, "", errors.New("offline and refresh are mutually exclusive")
	}
	return opts, absCfg, nil
}

func (s *mcpService) ensureSnapshotLocked(ctx context.Context, cfgPath string, explicitOpts *rulekit.LoadOptions, stateless bool) (*rulekit.Snapshot, string, error) {
	if s.closed {
		return nil, "", errors.New("service is closed")
	}
	target := cmp.Or(cfgPath, s.defaultPath)
	if target == "" {
		return nil, "", errors.New("no config loaded; pass config or call load_config first")
	}
	absPath, err := filepath.Abs(target)
	if err != nil {
		return nil, "", err
	}

	var opts rulekit.LoadOptions
	switch {
	case explicitOpts != nil:
		opts = *explicitOpts
		opts.ConfigPath = absPath
	case !stateless && s.hasPinnedOpts && absPath == s.defaultPath:
		opts = s.pinnedOpts
		opts.ForceRefresh = false
	default:
		opts = s.defaults
		opts.ConfigPath = absPath
		opts.ForceRefresh = false
	}
	optsKey := loadOptionsKey(opts)

	if s.active != nil && explicitOpts == nil && s.activePath == absPath && s.activeOptsKey == optsKey &&
		sourcesUnchanged(s.active.SourceDigests()) {
		return s.active, s.activePath, nil
	}

	snap, err := rulekit.Load(ctx, opts)
	if err != nil {
		return nil, "", err
	}
	if err := ctx.Err(); err != nil {
		if closeErr := snap.Close(); closeErr != nil {
			s.logCloseError(absPath, closeErr)
		}
		return nil, "", err
	}
	if s.closed {
		if closeErr := snap.Close(); closeErr != nil {
			s.logCloseError(absPath, closeErr)
		}
		return nil, "", errors.New("service is closed")
	}

	old := s.active
	oldPath := s.activePath
	s.active = snap
	s.activePath = absPath
	s.activeOptsKey = optsKey
	if !stateless && explicitOpts != nil {
		s.defaultPath = absPath
		s.pinnedOpts = opts
		s.pinnedOpts.ForceRefresh = false
		s.hasPinnedOpts = true
	}
	if old != nil {
		if err := old.Close(); err != nil {
			s.logCloseError(oldPath, err)
		}
	}
	return snap, absPath, nil
}

type LoadConfigInput struct {
	Config    string   `json:"config,omitempty" jsonschema:"Path to Mihomo YAML config (defaults to current or --config path)"`
	CacheDir  string   `json:"cache_dir,omitempty" jsonschema:"Optional cache directory override for remote rule-providers"`
	Overrides []string `json:"overrides,omitempty" jsonschema:"Optional repeatable <url-prefix>=<local-dir> overrides"`
	Offline   *bool    `json:"offline,omitempty" jsonschema:"Require providers and geodata to load without network access"`
	Refresh   *bool    `json:"refresh,omitempty" jsonschema:"Re-fetch unoverridden remote rule-providers into cache"`
}

type LoadConfigOutput struct {
	ConfigPath string               `json:"config_path"`
	Info       rulekit.SnapshotInfo `json:"info"`
}

func (s *mcpService) LoadConfig(ctx context.Context, in LoadConfigInput) (LoadConfigOutput, error) {
	return s.loadConfig(ctx, in, false)
}

func (s *mcpService) loadConfig(ctx context.Context, in LoadConfigInput, stateless bool) (LoadConfigOutput, error) {
	callCtx, cancel := s.toolContext(ctx)
	defer cancel()

	s.mu.Lock()
	defer s.mu.Unlock()
	target := cmp.Or(in.Config, s.defaultPath)
	if target == "" {
		return LoadConfigOutput{}, errors.New("config path is required")
	}
	opts, absCfg, err := s.buildLoadOptions(target, in.CacheDir, in.Overrides, in.Offline, in.Refresh)
	if err != nil {
		return LoadConfigOutput{}, err
	}
	snap, path, err := s.ensureSnapshotLocked(callCtx, absCfg, &opts, stateless)
	if err != nil {
		return LoadConfigOutput{}, err
	}
	info, err := snap.Inspect(callCtx)
	if err != nil {
		return LoadConfigOutput{}, err
	}
	return LoadConfigOutput{ConfigPath: path, Info: info}, nil
}

type EvalInput struct {
	Config  string          `json:"config,omitempty" jsonschema:"Optional config path; reuses loaded snapshot when omitted and unchanged"`
	Queries []rulekit.Query `json:"queries" jsonschema:"One or more host/ip queries to evaluate against real Mihomo matchers"`
}

type EvalOutput struct {
	ConfigPath string           `json:"config_path"`
	Results    []rulekit.Result `json:"results"`
}

func (s *mcpService) Eval(ctx context.Context, in EvalInput) (EvalOutput, error) {
	return s.eval(ctx, in, false)
}

func (s *mcpService) eval(ctx context.Context, in EvalInput, stateless bool) (EvalOutput, error) {
	if len(in.Queries) == 0 {
		return EvalOutput{}, errors.New("queries must not be empty")
	}
	callCtx, cancel := s.toolContext(ctx)
	defer cancel()

	s.mu.Lock()
	defer s.mu.Unlock()
	snap, path, err := s.ensureSnapshotLocked(callCtx, in.Config, nil, stateless)
	if err != nil {
		return EvalOutput{}, err
	}
	results, err := snap.EvalBatch(callCtx, in.Queries)
	if err != nil {
		return EvalOutput{}, err
	}
	return EvalOutput{ConfigPath: path, Results: results}, nil
}

type AuditInput struct {
	Config     string `json:"config,omitempty" jsonschema:"Optional config path; reuses loaded snapshot when omitted and unchanged"`
	MaxSamples *int   `json:"max_samples,omitempty" jsonschema:"Maximum sample entries per audit finding (defaults to 20)"`
}

type AuditOutput struct {
	ConfigPath string              `json:"config_path"`
	Audit      rulekit.AuditReport `json:"audit"`
}

func (s *mcpService) Audit(ctx context.Context, in AuditInput) (AuditOutput, error) {
	return s.audit(ctx, in, false)
}

func (s *mcpService) audit(ctx context.Context, in AuditInput, stateless bool) (AuditOutput, error) {
	maxSamples, err := resolveMaxSamples(in.MaxSamples)
	if err != nil {
		return AuditOutput{}, err
	}
	callCtx, cancel := s.toolContext(ctx)
	defer cancel()

	s.mu.Lock()
	defer s.mu.Unlock()
	snap, path, err := s.ensureSnapshotLocked(callCtx, in.Config, nil, stateless)
	if err != nil {
		return AuditOutput{}, err
	}
	report, err := snap.Audit(callCtx, rulekit.AuditOptions{MaxSamples: maxSamples})
	if err != nil {
		return AuditOutput{}, err
	}
	return AuditOutput{ConfigPath: path, Audit: report}, nil
}

type CheckIntentsInput struct {
	Config       string `json:"config,omitempty" jsonschema:"Optional config path; reuses loaded snapshot when omitted and unchanged"`
	IntentsPath  string `json:"intents_path,omitempty" jsonschema:"Path to executable intents.yaml file (mutually exclusive with intents_yaml)"`
	IntentsYAML  string `json:"intents_yaml,omitempty" jsonschema:"Inline executable intents YAML content (mutually exclusive with intents_path)"`
	IncludeAudit bool   `json:"include_audit,omitempty" jsonschema:"Also include the rule-set audit report (defaults to false for fast assertion iteration)"`
	MaxSamples   *int   `json:"max_samples,omitempty" jsonschema:"Maximum sample entries per audit finding when include_audit is true (defaults to 20)"`
}

type CheckIntentsOutput struct {
	ConfigPath string               `json:"config_path"`
	Report     rulekit.IntentReport `json:"report"`
	Audit      *rulekit.AuditReport `json:"audit,omitempty"`
}

func (s *mcpService) CheckIntents(ctx context.Context, in CheckIntentsInput) (CheckIntentsOutput, error) {
	return s.checkIntents(ctx, in, false)
}

func (s *mcpService) checkIntents(ctx context.Context, in CheckIntentsInput, stateless bool) (CheckIntentsOutput, error) {
	cases, err := loadIntentAssertions(in.IntentsPath, in.IntentsYAML, true)
	if err != nil {
		return CheckIntentsOutput{}, err
	}
	maxSamples, err := resolveMaxSamples(in.MaxSamples)
	if err != nil {
		return CheckIntentsOutput{}, err
	}
	callCtx, cancel := s.toolContext(ctx)
	defer cancel()

	s.mu.Lock()
	defer s.mu.Unlock()
	snap, path, err := s.ensureSnapshotLocked(callCtx, in.Config, nil, stateless)
	if err != nil {
		return CheckIntentsOutput{}, err
	}
	report, err := snap.VerifyIntents(callCtx, cases)
	if err != nil {
		return CheckIntentsOutput{}, err
	}
	out := CheckIntentsOutput{ConfigPath: path, Report: report}
	if in.IncludeAudit {
		auditReport, err := snap.Audit(callCtx, rulekit.AuditOptions{MaxSamples: maxSamples})
		if err != nil {
			return CheckIntentsOutput{}, err
		}
		out.Audit = &auditReport
	}
	return out, nil
}

type SearchProvidersInput struct {
	Config string                  `json:"config,omitempty" jsonschema:"Optional config path; reuses loaded snapshot when omitted and unchanged"`
	Probes []rulekit.ProviderProbe `json:"probes,omitempty" jsonschema:"Batch of host/ip probes (mutually exclusive with host/ip)"`
	Host   string                  `json:"host,omitempty" jsonschema:"Single domain/hostname probe (mutually exclusive with probes)"`
	IP     string                  `json:"ip,omitempty" jsonschema:"Single IP address probe (mutually exclusive with probes)"`
}

type SearchProvidersOutput struct {
	ConfigPath string                         `json:"config_path"`
	Results    []rulekit.ProviderSearchResult `json:"results"`
}

func (s *mcpService) SearchProviders(ctx context.Context, in SearchProvidersInput) (SearchProvidersOutput, error) {
	return s.searchProviders(ctx, in, false)
}

func (s *mcpService) searchProviders(ctx context.Context, in SearchProvidersInput, stateless bool) (SearchProvidersOutput, error) {
	hasSingle := in.Host != "" || in.IP != ""
	var probes []rulekit.ProviderProbe
	switch {
	case len(in.Probes) > 0 && hasSingle:
		return SearchProvidersOutput{}, errors.New("probes and host/ip are mutually exclusive")
	case len(in.Probes) > 0:
		probes = in.Probes
	case hasSingle:
		probes = []rulekit.ProviderProbe{{Host: in.Host, IP: in.IP}}
	default:
		return SearchProvidersOutput{}, errors.New("probes or host/ip is required")
	}
	callCtx, cancel := s.toolContext(ctx)
	defer cancel()

	s.mu.Lock()
	defer s.mu.Unlock()
	snap, path, err := s.ensureSnapshotLocked(callCtx, in.Config, nil, stateless)
	if err != nil {
		return SearchProvidersOutput{}, err
	}
	results, err := snap.SearchProvidersBatch(callCtx, probes)
	if err != nil {
		return SearchProvidersOutput{}, err
	}
	return SearchProvidersOutput{ConfigPath: path, Results: results}, nil
}

type DiffConfigsInput struct {
	BaseConfig   string          `json:"base_config" jsonschema:"Path to baseline Mihomo YAML config"`
	HeadConfig   string          `json:"head_config" jsonschema:"Path to candidate Mihomo YAML config"`
	Queries      []rulekit.Query `json:"queries,omitempty" jsonschema:"Explicit queries to compare between base and head"`
	IntentsPath  string          `json:"intents_path,omitempty" jsonschema:"Optional intents.yaml file supplying probe queries"`
	IntentsYAML  string          `json:"intents_yaml,omitempty" jsonschema:"Optional inline intents YAML supplying probe queries"`
	CacheDir     string          `json:"cache_dir,omitempty" jsonschema:"Optional cache directory override"`
	Overrides    []string        `json:"overrides,omitempty" jsonschema:"Optional repeatable <url-prefix>=<local-dir> overrides"`
	Offline      *bool           `json:"offline,omitempty" jsonschema:"Require providers and geodata to load without network access"`
	IncludeAudit bool            `json:"include_audit,omitempty" jsonschema:"Also compute base/head audit summaries (defaults to false)"`
	MaxSamples   *int            `json:"max_samples,omitempty" jsonschema:"Maximum sample entries per audit summary when include_audit is true (defaults to 20)"`
}

type FieldChange struct {
	Field string `json:"field"`
	Base  any    `json:"base"`
	Head  any    `json:"head"`
}

type QueryDiff struct {
	Query   rulekit.Query `json:"query"`
	Changes []FieldChange `json:"changes"`
}

type DiffConfigsOutput struct {
	BaseConfig       string                `json:"base_config"`
	HeadConfig       string                `json:"head_config"`
	TotalQueries     int                   `json:"total_queries"`
	UnchangedCount   int                   `json:"unchanged_count"`
	Changes          []QueryDiff           `json:"changes,omitempty"`
	BaseAuditSummary *rulekit.AuditSummary `json:"base_audit_summary,omitempty"`
	HeadAuditSummary *rulekit.AuditSummary `json:"head_audit_summary,omitempty"`
}

func (s *mcpService) loadOrReuseLocked(ctx context.Context, absPath string, opts rulekit.LoadOptions) (*rulekit.Snapshot, bool, error) {
	if s.active != nil && s.activePath == absPath && s.activeOptsKey == loadOptionsKey(opts) &&
		sourcesUnchanged(s.active.SourceDigests()) {
		return s.active, false, nil
	}
	snap, err := rulekit.Load(ctx, opts)
	if err != nil {
		return nil, false, err
	}
	return snap, true, nil
}

func (s *mcpService) DiffConfigs(ctx context.Context, in DiffConfigsInput) (out DiffConfigsOutput, retErr error) {
	if in.BaseConfig == "" || in.HeadConfig == "" {
		return DiffConfigsOutput{}, errors.New("base_config and head_config are required")
	}
	maxSamples, err := resolveMaxSamples(in.MaxSamples)
	if err != nil {
		return DiffConfigsOutput{}, err
	}
	cases, err := loadIntentAssertions(in.IntentsPath, in.IntentsYAML, false)
	if err != nil {
		return DiffConfigsOutput{}, err
	}
	queries := make([]rulekit.Query, 0, len(in.Queries)+len(cases))
	queries = append(queries, in.Queries...)
	for _, c := range cases {
		queries = append(queries, c.Query)
	}
	if len(queries) == 0 {
		return DiffConfigsOutput{}, errors.New("at least one query or intents source is required")
	}

	callCtx, cancel := s.toolContext(ctx)
	defer cancel()

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return DiffConfigsOutput{}, errors.New("service is closed")
	}
	baseOpts, basePath, err := s.buildLoadOptions(in.BaseConfig, in.CacheDir, in.Overrides, in.Offline, nil)
	if err != nil {
		return DiffConfigsOutput{}, err
	}
	headOpts, headPath, err := s.buildLoadOptions(in.HeadConfig, in.CacheDir, in.Overrides, in.Offline, nil)
	if err != nil {
		return DiffConfigsOutput{}, err
	}

	baseSnap, baseOwned, err := s.loadOrReuseLocked(callCtx, basePath, baseOpts)
	if err != nil {
		return DiffConfigsOutput{}, fmt.Errorf("load base_config: %w", err)
	}
	if baseOwned {
		defer func() { retErr = errors.Join(retErr, baseSnap.Close()) }()
	}

	headSnap, headOwned, err := s.loadOrReuseLocked(callCtx, headPath, headOpts)
	if err != nil {
		return DiffConfigsOutput{}, fmt.Errorf("load head_config: %w", err)
	}
	if headOwned {
		defer func() { retErr = errors.Join(retErr, headSnap.Close()) }()
	}

	baseResults, err := baseSnap.EvalBatch(callCtx, queries)
	if err != nil {
		return DiffConfigsOutput{}, fmt.Errorf("eval base_config: %w", err)
	}
	headResults, err := headSnap.EvalBatch(callCtx, queries)
	if err != nil {
		return DiffConfigsOutput{}, fmt.Errorf("eval head_config: %w", err)
	}

	out = DiffConfigsOutput{
		BaseConfig:   basePath,
		HeadConfig:   headPath,
		TotalQueries: len(queries),
	}
	if in.IncludeAudit {
		auditOpts := rulekit.AuditOptions{MaxSamples: maxSamples}
		baseAudit, err := baseSnap.Audit(callCtx, auditOpts)
		if err != nil {
			return DiffConfigsOutput{}, fmt.Errorf("audit base_config: %w", err)
		}
		headAudit, err := headSnap.Audit(callCtx, auditOpts)
		if err != nil {
			return DiffConfigsOutput{}, fmt.Errorf("audit head_config: %w", err)
		}
		out.BaseAuditSummary = &baseAudit.Summary
		out.HeadAuditSummary = &headAudit.Summary
	}
	for i := range queries {
		changes := diffResultFields(baseResults[i], headResults[i])
		if len(changes) == 0 {
			out.UnchangedCount++
			continue
		}
		out.Changes = append(out.Changes, QueryDiff{
			Query:   headResults[i].Query,
			Changes: changes,
		})
	}
	return out, nil
}

func diffResultFields(base, head rulekit.Result) []FieldChange {
	var changes []FieldChange
	if base.Match.Target != head.Match.Target {
		changes = append(changes, FieldChange{Field: "target", Base: base.Match.Target, Head: head.Match.Target})
	}
	if base.FinalOutbound != head.FinalOutbound {
		changes = append(changes, FieldChange{Field: "final", Base: base.FinalOutbound, Head: head.FinalOutbound})
	}
	if base.Match.Provider != head.Match.Provider {
		changes = append(changes, FieldChange{Field: "provider", Base: base.Match.Provider, Head: head.Match.Provider})
	}
	if base.DNSBypassEnabled != head.DNSBypassEnabled {
		changes = append(changes, FieldChange{Field: "dns_bypass_enabled", Base: base.DNSBypassEnabled, Head: head.DNSBypassEnabled})
	}
	if base.DNSBypassDirect != head.DNSBypassDirect {
		changes = append(changes, FieldChange{Field: "dns_bypass_direct", Base: base.DNSBypassDirect, Head: head.DNSBypassDirect})
	}
	if base.DNSBypassDecided != head.DNSBypassDecided {
		changes = append(changes, FieldChange{Field: "dns_bypass_decided", Base: base.DNSBypassDecided, Head: head.DNSBypassDecided})
	}
	if base.DNSPolicy != head.DNSPolicy {
		changes = append(changes, FieldChange{Field: "dns_policy", Base: base.DNSPolicy, Head: head.DNSPolicy})
	}
	if !slices.Equal(base.DNSServers, head.DNSServers) {
		changes = append(changes, FieldChange{Field: "dns_servers", Base: base.DNSServers, Head: head.DNSServers})
	}
	return changes
}

func loadIntentAssertions(path, inline string, required bool) ([]rulekit.Assertion, error) {
	if path != "" && inline != "" {
		return nil, errors.New("intents_path and intents_yaml are mutually exclusive")
	}
	var buf []byte
	switch {
	case path != "":
		var err error
		buf, err = os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read intents: %w", err)
		}
	case inline != "":
		buf = []byte(inline)
	default:
		if required {
			return nil, errors.New("either intents_path or intents_yaml is required")
		}
		return nil, nil
	}
	cases, err := rulekit.ParseIntents(buf)
	if err != nil {
		return nil, fmt.Errorf("parse intents: %w", err)
	}
	return cases, nil
}

func readOnlyTool(name, title, description string, openWorld bool) *mcp.Tool {
	return &mcp.Tool{
		Name:        name,
		Title:       title,
		Description: description,
		Annotations: &mcp.ToolAnnotations{
			Title:          title,
			ReadOnlyHint:   true,
			IdempotentHint: true,
			OpenWorldHint:  &openWorld,
		},
	}
}

// NewMCPServer exposes rulekit's Snapshot verification engine as typed MCP tools.
func NewMCPServer(svc *mcpService) *mcp.Server {
	return newMCPServer(svc, false)
}

func newMCPServer(svc *mcpService, stateless bool) *mcp.Server {
	openWorld := !svc.defaults.Offline
	instructions := "Read-only Mihomo config verification harness backed by real Mihomo matchers. Call load_config to pin a config and inspect groups, providers, ordered rules, and DNS settings (subsequent tools reuse the warm snapshot and auto-reload when tracked files change). Use eval for batch routing/DNS probes, audit for cached shadowing/DNS-bypass/non-MRS checks, check_intents for fast intents.yaml assertions (pass include_audit=true for audit output), search_providers for single or batch probes[], and diff_configs for compact field-level diffs."
	if stateless {
		instructions = "Read-only Mihomo config verification harness backed by real Mihomo matchers. Stateless HTTP mode uses each request's config (or the server's fixed startup --config default) and never pins per-request options across clients. Use load_config to inspect groups, providers, ordered rules, and DNS settings, eval for batch routing/DNS probes, audit for cached shadowing/DNS-bypass/non-MRS checks, check_intents for fast intents.yaml assertions (include_audit=true for audit output), search_providers for single or batch probes[], and diff_configs for compact field-level diffs."
	}
	server := mcp.NewServer(&mcp.Implementation{
		Name:    "rulekit",
		Version: mcpVersion,
	}, &mcp.ServerOptions{
		Instructions: instructions,
	})

	mcp.AddTool(server, readOnlyTool(
		"load_config", "Load Mihomo config",
		"Load or reload a Mihomo YAML config into the warm snapshot and return its mode, DNS summary, proxy groups, rule-providers, and ordered rules.",
		openWorld,
	), func(ctx context.Context, _ *mcp.CallToolRequest, in LoadConfigInput) (*mcp.CallToolResult, any, error) {
		out, err := svc.loadConfig(ctx, in, stateless)
		return nil, out, err
	})

	mcp.AddTool(server, readOnlyTool(
		"eval", "Evaluate routing queries",
		"Evaluate one or more host/IP/port/network queries (with optional selector overrides) against real Mihomo matchers, DNS bypass rules, and DNS policies.",
		openWorld,
	), func(ctx context.Context, _ *mcp.CallToolRequest, in EvalInput) (*mcp.CallToolResult, any, error) {
		out, err := svc.eval(ctx, in, stateless)
		return nil, out, err
	})

	mcp.AddTool(server, readOnlyTool(
		"audit", "Audit routing rules",
		"Check for cross-target rule shadowing, DNS-bypass barriers blocking direct domain rules, and non-.mrs or invalid rule-providers (cached per snapshot).",
		openWorld,
	), func(ctx context.Context, _ *mcp.CallToolRequest, in AuditInput) (*mcp.CallToolResult, any, error) {
		out, err := svc.audit(ctx, in, stateless)
		return nil, out, err
	})

	mcp.AddTool(server, readOnlyTool(
		"check_intents", "Verify executable intents",
		"Verify executable intents.yaml assertions (from intents_path or inline intents_yaml). Set include_audit=true to also attach the rule audit report.",
		openWorld,
	), func(ctx context.Context, _ *mcp.CallToolRequest, in CheckIntentsInput) (*mcp.CallToolResult, any, error) {
		out, err := svc.checkIntents(ctx, in, stateless)
		return nil, out, err
	})

	mcp.AddTool(server, readOnlyTool(
		"search_providers", "Search matching rule-providers",
		"Find every loaded rule-provider matching probes[] (or a single host/ip) and return the top-level rules referencing each provider.",
		openWorld,
	), func(ctx context.Context, _ *mcp.CallToolRequest, in SearchProvidersInput) (*mcp.CallToolResult, any, error) {
		out, err := svc.searchProviders(ctx, in, stateless)
		return nil, out, err
	})

	mcp.AddTool(server, readOnlyTool(
		"diff_configs", "Diff two Mihomo configs",
		"Compare base_config and head_config (reusing the warm snapshot when matching) and return compact field-level routing/DNS diffs. Set include_audit=true for audit summaries.",
		openWorld,
	), func(ctx context.Context, _ *mcp.CallToolRequest, in DiffConfigsInput) (*mcp.CallToolResult, any, error) {
		out, err := svc.DiffConfigs(ctx, in)
		return nil, out, err
	})

	return server
}

func isLoopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validateOriginAndLimitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if origin := r.Header.Get("Origin"); origin != "" {
			wantScheme := "http"
			if r.TLS != nil {
				wantScheme = "https"
			}
			u, err := url.Parse(origin)
			if err != nil || u.Scheme != wantScheme || u.Host == "" ||
				!strings.EqualFold(u.Host, r.Host) ||
				u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
				http.Error(w, "origin not allowed", http.StatusForbidden)
				return
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxMCPRequestBodyBytes)
		next.ServeHTTP(w, r)
	})
}

// NewMCPHTTPHandler exposes the stateless Streamable HTTP MCP endpoint at /mcp.
func NewMCPHTTPHandler(svc *mcpService) http.Handler {
	server := newMCPServer(svc, true)
	mcpHandler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return server
	}, &mcp.StreamableHTTPOptions{
		Stateless:    true,
		JSONResponse: true,
	})
	mux := http.NewServeMux()
	mux.Handle("/mcp", validateOriginAndLimitBody(mcpHandler))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
	})
	return http.TimeoutHandler(mux, 60*time.Second, "request timed out")
}
