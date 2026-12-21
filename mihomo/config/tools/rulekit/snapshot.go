package rulekit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/resource"
	"github.com/metacubex/mihomo/component/trie"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/dns"
	_ "github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/rules"
	RC "github.com/metacubex/mihomo/rules/common"
	RP "github.com/metacubex/mihomo/rules/provider"
	"github.com/metacubex/mihomo/tunnel"
	"gopkg.in/yaml.v3"
)

// engineMu serializes operations that mutate mihomo's process-global C.Path, geodata, and tunnel state.
var (
	engineMu   sync.Mutex
	activeSnap *Snapshot
)

// URLOverride redirects remote rule-provider URLs matching Prefix to local files under Dir.
type URLOverride struct {
	Prefix string
	Dir    string
}

// ParseURLOverride parses a "<http(s)-prefix>=<local-dir>" override specification.
func ParseURLOverride(raw string) (URLOverride, error) {
	prefix, dir, ok := strings.Cut(raw, "=")
	if !ok {
		return URLOverride{}, fmt.Errorf("invalid override %q (want <url-prefix>=<dir>)", raw)
	}
	prefix = strings.TrimSpace(prefix)
	dir = strings.TrimSpace(dir)
	if !strings.HasPrefix(prefix, "http://") && !strings.HasPrefix(prefix, "https://") {
		return URLOverride{}, fmt.Errorf("override prefix %q must start with http:// or https://", prefix)
	}
	if dir == "" {
		return URLOverride{}, fmt.Errorf("override %q has empty directory", raw)
	}
	return URLOverride{Prefix: prefix, Dir: dir}, nil
}

// LoadOptions configures loading an isolated mihomo Snapshot.
type LoadOptions struct {
	ConfigPath   string
	CacheDir     string
	Overrides    []URLOverride
	Offline      bool
	ForceRefresh bool
}

type classicalEntry struct {
	raw      string
	ruleType C.RuleType
	typeName string
	payload  string
	rule     C.Rule
}

type providerMeta struct {
	name           string
	originalType   string
	url            string
	behavior       P.RuleBehavior
	format         P.RuleFormat
	localPath      string
	sha256         string
	inlinePayload  []string
	domainEntries  []string
	ipCIDREntries  []netip.Prefix
	classicalRules []classicalEntry
}

type dnsPolicyTarget struct {
	label   string
	servers []string
}

type compiledDNSPolicy struct {
	label   string
	matcher C.DomainMatcher
	servers []string
	trie    *trie.DomainTrie[dnsPolicyTarget]
}

// Snapshot is an isolated, self-contained mihomo evaluation engine.
// All mutable mihomo objects remain private so callers (CLI, future MCP) share one safe boundary.
type Snapshot struct {
	configPath  string
	cfg         *config.Config
	providers   map[string]*providerMeta
	stagingDir  string
	dnsPolicies []compiledDNSPolicy
}

// Load parses opts.ConfigPath into an isolated Snapshot using URL overrides and cache/HTTP fetching.
func Load(ctx context.Context, opts LoadOptions) (*Snapshot, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	absCfg, err := filepath.Abs(opts.ConfigPath)
	if err != nil {
		return nil, err
	}
	buf, err := os.ReadFile(absCfg)
	if err != nil {
		return nil, err
	}
	rawCfg, err := unmarshalRawConfigLocked(buf)
	if err != nil {
		return nil, fmt.Errorf("unmarshal %s: %w", absCfg, err)
	}

	stagingDir, err := os.MkdirTemp("", "rulekit-*")
	if err != nil {
		return nil, err
	}
	cleanupStaging := true
	defer func() {
		if cleanupStaging {
			_ = os.RemoveAll(stagingDir)
		}
	}()
	if err := os.MkdirAll(filepath.Join(stagingDir, "providers"), 0o755); err != nil {
		return nil, err
	}

	metas, err := rewriteProviders(ctx, rawCfg, filepath.Dir(absCfg), stagingDir, opts)
	if err != nil {
		return nil, err
	}
	sanitizeRawConfig(rawCfg)
	if opts.Offline {
		if err := checkOfflineGeoRequirements(rawCfg, metas); err != nil {
			return nil, err
		}
	}

	engineMu.Lock()
	defer engineMu.Unlock()
	prevHome := C.Path.HomeDir()
	defer C.SetHomeDir(prevHome)
	prevLevel := log.Level()
	log.SetLevel(log.SILENT)
	defer log.SetLevel(prevLevel)
	C.SetHomeDir(stagingDir)

	cfg, parseErr := config.ParseRawConfig(rawCfg)
	if parseErr != nil {
		return nil, fmt.Errorf("parse %s: %w", absCfg, parseErr)
	}

	snap := &Snapshot{
		configPath: absCfg,
		cfg:        cfg,
		providers:  metas,
		stagingDir: stagingDir,
	}
	for _, name := range sortedKeys(cfg.RuleProviders) {
		rp := cfg.RuleProviders[name]
		if err := rp.Initial(); err != nil {
			cleanupStaging = false
			engineMu.Unlock()
			_ = snap.Close()
			engineMu.Lock()
			return nil, fmt.Errorf("initial rule-provider %q: %w", name, err)
		}
		if err := populateProviderEntries(metas[name], rp); err != nil {
			cleanupStaging = false
			engineMu.Unlock()
			_ = snap.Close()
			engineMu.Lock()
			return nil, fmt.Errorf("inspect rule-provider %q: %w", name, err)
		}
	}

	snap.dnsPolicies = compileDNSPolicies(cfg.DNS)
	cleanupStaging = false
	return snap, nil
}

// Close clears global tunnel references held by this Snapshot, stops providers, and deletes staging files.
func (s *Snapshot) Close() error {
	if s == nil {
		return nil
	}
	engineMu.Lock()
	if activeSnap == s {
		tunnel.UpdateRules(nil, nil, nil)
		tunnel.UpdateProxies(nil, nil)
		activeSnap = nil
	}
	engineMu.Unlock()

	var firstErr error
	if s.cfg != nil {
		for _, rp := range s.cfg.RuleProviders {
			if closer, ok := rp.(interface{ Close() error }); ok {
				if err := closer.Close(); err != nil && firstErr == nil {
					firstErr = err
				}
			}
		}
	}
	if s.stagingDir != "" {
		if err := os.RemoveAll(s.stagingDir); err != nil && firstErr == nil {
			firstErr = err
		}
		s.stagingDir = ""
	}
	return firstErr
}

// CachePath returns the deterministic local cache path for a remote provider URL.
func CachePath(cacheDir, rawURL string) string {
	sum := sha256.Sum256([]byte(rawURL))
	prefix := hex.EncodeToString(sum[:8])
	base := "rules"
	if idx := strings.LastIndex(rawURL, "/"); idx >= 0 && idx+1 < len(rawURL) {
		base = rawURL[idx+1:]
	}
	if q := strings.IndexAny(base, "?#"); q >= 0 {
		base = base[:q]
	}
	base = sanitizeFilename(base)
	if base == "" {
		base = "rules"
	}
	return filepath.Join(cacheDir, prefix+"_"+base)
}

func sanitizeFilename(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return strings.Trim(b.String(), "._")
}

func ensureCachedURL(ctx context.Context, rawURL, cacheDir string, offline, force bool) (string, error) {
	if cacheDir == "" {
		return "", fmt.Errorf("cache directory is required for %s", rawURL)
	}
	dst := CachePath(cacheDir, rawURL)
	if !force {
		if info, err := os.Stat(dst); err == nil && !info.IsDir() && info.Size() > 0 {
			return filepath.Abs(dst)
		}
	}
	if offline {
		return "", fmt.Errorf("offline mode: cached file missing for %s (expected %s)", rawURL, dst)
	}
	vehicle := resource.NewHTTPVehicle(rawURL, dst, "", nil, resource.DefaultHttpTimeout, 0)
	buf, _, err := vehicle.Read(ctx, utils.HashType{})
	if err != nil {
		return "", fmt.Errorf("fetch %s: %w", rawURL, err)
	}
	if err := writeFileAtomic(dst, buf); err != nil {
		return "", fmt.Errorf("cache %s: %w", rawURL, err)
	}
	return filepath.Abs(dst)
}

func resolveURLOverride(rawURL string, overrides []URLOverride) (pathStr string, matched bool, err error) {
	bestLen := -1
	var best URLOverride
	for _, ov := range overrides {
		if strings.HasPrefix(rawURL, ov.Prefix) && len(ov.Prefix) > bestLen {
			best = ov
			bestLen = len(ov.Prefix)
		}
	}
	if bestLen < 0 {
		return "", false, nil
	}
	rel := strings.TrimPrefix(rawURL, best.Prefix)
	if q := strings.IndexAny(rel, "?#"); q >= 0 {
		rel = rel[:q]
	}
	rel = strings.TrimLeft(rel, "/")
	if rel == "" {
		return "", true, fmt.Errorf("override %s=%s matched %s with empty relative path", best.Prefix, best.Dir, rawURL)
	}
	cleaned := strings.TrimPrefix(path.Clean("/"+rel), "/")
	if cleaned == "" || cleaned == "." {
		return "", true, fmt.Errorf("override %s=%s resolved invalid path for %s", best.Prefix, best.Dir, rawURL)
	}
	absDir, err := filepath.Abs(best.Dir)
	if err != nil {
		return "", true, err
	}
	candidate := filepath.Join(absDir, filepath.FromSlash(cleaned))
	absCandidate, err := filepath.Abs(candidate)
	if err != nil {
		return "", true, err
	}
	relCheck, err := filepath.Rel(absDir, absCandidate)
	if err != nil || strings.HasPrefix(relCheck, "..") {
		return "", true, fmt.Errorf("override path escapes %s: %s", absDir, rawURL)
	}
	info, err := os.Stat(absCandidate)
	if err != nil || info.IsDir() {
		return "", true, fmt.Errorf("override file missing for %s (expected %s)", rawURL, absCandidate)
	}
	return absCandidate, true, nil
}

func rewriteProviders(ctx context.Context, rawCfg *config.RawConfig, cfgDir, stagingDir string, opts LoadOptions) (map[string]*providerMeta, error) {
	metas := make(map[string]*providerMeta, len(rawCfg.RuleProvider))
	names := sortedKeys(rawCfg.RuleProvider)
	for idx, name := range names {
		mapping := rawCfg.RuleProvider[name]
		origType, _ := mapping["type"].(string)
		behaviorStr, _ := mapping["behavior"].(string)
		behavior, err := P.ParseBehavior(behaviorStr)
		if err != nil {
			return nil, fmt.Errorf("rule-provider %q invalid behavior %q: %w", name, behaviorStr, err)
		}
		formatStr, _ := mapping["format"].(string)
		if formatStr == "" {
			formatStr = "yaml"
		}
		format, err := P.ParseRuleFormat(formatStr)
		if err != nil {
			return nil, fmt.Errorf("rule-provider %q invalid format %q: %w", name, formatStr, err)
		}

		meta := &providerMeta{
			name:         name,
			originalType: origType,
			behavior:     behavior,
			format:       format,
		}

		switch origType {
		case "inline":
			if payload, ok := mapping["payload"]; ok {
				lines, err := toStringSlice(payload)
				if err != nil {
					return nil, fmt.Errorf("rule-provider %q payload: %w", name, err)
				}
				meta.inlinePayload = lines
			}
		case "http":
			rawURL, _ := mapping["url"].(string)
			meta.url = rawURL
			resolvedPath, matched, err := resolveURLOverride(rawURL, opts.Overrides)
			if err != nil {
				return nil, fmt.Errorf("rule-provider %q: %w", name, err)
			}
			if !matched {
				resolvedPath, err = ensureCachedURL(ctx, rawURL, opts.CacheDir, opts.Offline, opts.ForceRefresh)
				if err != nil {
					return nil, fmt.Errorf("rule-provider %q: %w", name, err)
				}
			}
			if err := stageProviderFile(resolvedPath, idx, name, stagingDir, meta, mapping); err != nil {
				return nil, fmt.Errorf("stage rule-provider %q: %w", name, err)
			}
		case "file":
			rawPath, _ := mapping["path"].(string)
			if rawPath == "" {
				return nil, fmt.Errorf("rule-provider %q has type=file without path", name)
			}
			absFile := rawPath
			if !filepath.IsAbs(absFile) {
				absFile = filepath.Join(cfgDir, rawPath)
			}
			absFile, err = filepath.Abs(absFile)
			if err != nil {
				return nil, fmt.Errorf("rule-provider %q path: %w", name, err)
			}
			if info, err := os.Stat(absFile); err != nil || info.IsDir() {
				return nil, fmt.Errorf("rule-provider %q file not found: %s", name, absFile)
			}
			if err := stageProviderFile(absFile, idx, name, stagingDir, meta, mapping); err != nil {
				return nil, fmt.Errorf("stage rule-provider %q: %w", name, err)
			}
		default:
			return nil, fmt.Errorf("rule-provider %q unsupported type %q", name, origType)
		}

		metas[name] = meta
	}
	return metas, nil
}

func stageProviderFile(srcPath string, idx int, name, stagingDir string, meta *providerMeta, mapping map[string]any) error {
	relStage := filepath.Join("providers", fmt.Sprintf("%03d_%s", idx, sanitizeFilename(name)))
	dstPath := filepath.Join(stagingDir, relStage)
	sumHex, err := copyFileWithSHA256(srcPath, dstPath)
	if err != nil {
		return err
	}
	meta.localPath = srcPath
	meta.sha256 = sumHex
	mapping["type"] = "file"
	mapping["path"] = relStage
	mapping["interval"] = 0
	delete(mapping, "url")
	delete(mapping, "proxy")
	delete(mapping, "header")
	return nil
}

func copyFileWithSHA256(srcPath, dstPath string) (string, error) {
	in, err := os.Open(srcPath)
	if err != nil {
		return "", err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(out, h), in); err != nil {
		_ = out.Close()
		return "", err
	}
	if err := out.Close(); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func writeFileAtomic(dst string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func unmarshalRawConfigLocked(buf []byte) (*config.RawConfig, error) {
	engineMu.Lock()
	defer engineMu.Unlock()
	return config.UnmarshalRawConfig(buf)
}

func checkOfflineGeoRequirements(rawCfg *config.RawConfig, metas map[string]*providerMeta) error {
	checkRuleLine := func(scope, ruleLine string) error {
		tp, _, _, _ := RC.ParseRulePayload(ruleLine, false)
		switch tp {
		case "GEOSITE", "GEOIP", "SRC-GEOIP", "IP-ASN", "SRC-IP-ASN":
			return fmt.Errorf("offline mode: %s %q requires remote geodata database", scope, ruleLine)
		}
		return nil
	}
	for _, ruleLine := range rawCfg.Rule {
		if err := checkRuleLine("rule", ruleLine); err != nil {
			return err
		}
	}
	for subName, ruleLines := range rawCfg.SubRules {
		for _, ruleLine := range ruleLines {
			if err := checkRuleLine("sub-rule "+subName, ruleLine); err != nil {
				return err
			}
		}
	}
	for _, meta := range metas {
		if meta.behavior != P.Classical {
			continue
		}
		lines := meta.inlinePayload
		if meta.originalType != "inline" && meta.localPath != "" {
			if buf, err := os.ReadFile(meta.localPath); err == nil {
				lines, _ = parseRuleLines(buf, meta.format)
			}
		}
		for _, ruleLine := range lines {
			if err := checkRuleLine("provider "+meta.name, ruleLine); err != nil {
				return err
			}
		}
	}
	if rawCfg.DNS.NameServerPolicy != nil {
		for pair := rawCfg.DNS.NameServerPolicy.Oldest(); pair != nil; pair = pair.Next() {
			lower := strings.ToLower(strings.TrimSpace(pair.Key))
			if strings.HasPrefix(lower, "geosite:") {
				return fmt.Errorf("offline mode: nameserver-policy %q requires remote geodata database", pair.Key)
			}
		}
	}
	return nil
}

func sanitizeRawConfig(rawCfg *config.RawConfig) {
	rawCfg.Tailnet.Enable = false
	rawCfg.Profile.StoreSelected = false
	rawCfg.Profile.StoreFakeIP = false
	rawCfg.GeoAutoUpdate = false
	if cp := rawCfg.Tun.CapturePolicy; cp != nil {
		if len(cp.SourceInterfaces) > 0 {
			cp.SourceInterfaces = nil
			if len(cp.Sources) == 0 {
				cp.Sources = []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")}
			}
		}
	}
}

func populateProviderEntries(meta *providerMeta, rp P.RuleProvider) error {
	switch meta.behavior {
	case P.Domain:
		dumper, ok := rp.Strategy().(interface{ DumpMrs(func(string) bool) })
		if !ok {
			return errors.New("domain strategy missing DumpMrs")
		}
		dumper.DumpMrs(func(key string) bool {
			meta.domainEntries = append(meta.domainEntries, key)
			return true
		})
	case P.IPCIDR:
		dumper, ok := rp.Strategy().(interface{ DumpMrs(func(string) bool) })
		if !ok {
			return errors.New("ipcidr strategy missing DumpMrs")
		}
		var parseErr error
		dumper.DumpMrs(func(key string) bool {
			p, err := netip.ParsePrefix(key)
			if err != nil {
				parseErr = err
				return false
			}
			meta.ipCIDREntries = append(meta.ipCIDREntries, p)
			return true
		})
		if parseErr != nil {
			return parseErr
		}
	case P.Classical:
		var lines []string
		if meta.originalType == "inline" {
			lines = meta.inlinePayload
		} else {
			buf, err := os.ReadFile(meta.localPath)
			if err != nil {
				return err
			}
			lines, err = parseRuleLines(buf, meta.format)
			if err != nil {
				return err
			}
		}
		for _, line := range lines {
			tp, payload, _, params := RC.ParseRulePayload(line, false)
			switch tp {
			case "MATCH", "RULE-SET", "SUB-RULE":
				continue
			}
			parsed, err := rules.ParseRule(tp, payload, "", params, nil)
			if err != nil {
				continue
			}
			meta.classicalRules = append(meta.classicalRules, classicalEntry{
				raw:      line,
				ruleType: parsed.RuleType(),
				typeName: tp,
				payload:  payload,
				rule:     parsed,
			})
		}
	}
	return nil
}

type yamlRulePayload struct {
	Payload []string `yaml:"payload"`
	Rules   []string `yaml:"rules"`
}

func parseRuleLines(buf []byte, format P.RuleFormat) ([]string, error) {
	switch format {
	case P.TextRule:
		return filterNonEmptyLines(strings.Split(string(buf), "\n")), nil
	case P.YamlRule:
		var doc yamlRulePayload
		if err := yaml.Unmarshal(buf, &doc); err != nil {
			return nil, err
		}
		if len(doc.Payload) > 0 {
			return filterNonEmptyLines(doc.Payload), nil
		}
		if len(doc.Rules) > 0 {
			return filterNonEmptyLines(doc.Rules), nil
		}
		return nil, RP.ErrNoPayload
	default:
		return nil, fmt.Errorf("unsupported rule format for text/yaml parsing: %s", format.String())
	}
}

func filterNonEmptyLines(lines []string) []string {
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, "//") {
			continue
		}
		out = append(out, s)
	}
	return out
}

func toStringSlice(v any) ([]string, error) {
	switch val := v.(type) {
	case []string:
		return append([]string(nil), val...), nil
	case []any:
		out := make([]string, 0, len(val))
		for _, item := range val {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("non-string payload entry %T", item)
			}
			out = append(out, s)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unexpected payload type %T", v)
	}
}

func compileDNSPolicies(dnsCfg *config.DNS) []compiledDNSPolicy {
	if dnsCfg == nil || len(dnsCfg.NameServerPolicy) == 0 {
		return nil
	}
	var compiled []compiledDNSPolicy
	var currentTrie *trie.DomainTrie[dnsPolicyTarget]
	flushTrie := func() {
		if currentTrie != nil {
			currentTrie.Optimize()
			compiled = append(compiled, compiledDNSPolicy{trie: currentTrie})
			currentTrie = nil
		}
	}
	for _, p := range dnsCfg.NameServerPolicy {
		servers := formatNameServers(p.NameServers)
		if p.Matcher != nil {
			flushTrie()
			compiled = append(compiled, compiledDNSPolicy{
				label:   matcherLabel(p.Matcher),
				matcher: p.Matcher,
				servers: servers,
			})
			continue
		}
		if currentTrie == nil {
			currentTrie = trie.New[dnsPolicyTarget]()
		}
		_ = currentTrie.Insert(p.Domain, dnsPolicyTarget{
			label:   p.Domain,
			servers: servers,
		})
	}
	flushTrie()
	return compiled
}

func matcherLabel(m C.DomainMatcher) string {
	if rs, ok := m.(*RP.RuleSet); ok {
		return "rule-set:" + rs.Payload()
	}
	if r, ok := m.(C.Rule); ok {
		return strings.ToLower(r.RuleType().String()) + ":" + r.Payload()
	}
	return "matcher"
}

func formatNameServers(servers []dns.NameServer) []string {
	out := make([]string, 0, len(servers))
	for _, ns := range servers {
		var s string
		switch ns.Net {
		case "":
			s = ns.Addr
		case "system":
			s = "system"
		case "https":
			s = ns.Addr
		default:
			s = ns.Net + "://" + ns.Addr
		}
		if ns.ProxyName != "" {
			s += "#" + ns.ProxyName
		}
		out = append(out, s)
	}
	return out
}

func installSnapshotLocked(snap *Snapshot) {
	activeSnap = snap
	tunnel.SetMode(snap.cfg.General.Mode)
	tunnel.UpdateProxies(snap.cfg.Proxies, snap.cfg.Providers)
	tunnel.UpdateRules(snap.cfg.Rules, snap.cfg.SubRules, snap.cfg.RuleProviders)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
