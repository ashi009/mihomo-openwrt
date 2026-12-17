package rulekit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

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

// engineMu serializes operations that mutate mihomo's process-global C.Path and tunnel state.
var engineMu sync.Mutex

// ClassicalEntry captures one parsed rule line from a classical rule-provider.
type ClassicalEntry struct {
	Raw      string
	RuleType C.RuleType
	TypeName string
	Payload  string
	Params   []string
	Rule     C.Rule
}

// ProviderMeta holds metadata and inspectable entries for a loaded rule-provider.
type ProviderMeta struct {
	Name           string
	OriginalType   string
	URL            string
	Behavior       P.RuleBehavior
	Format         P.RuleFormat
	LocalPath      string
	InlinePayload  []string
	DomainEntries  []string
	IPCidrEntries  []netip.Prefix
	ClassicalRules []ClassicalEntry
}

// FetchResult describes one remote rule-provider checked or downloaded by Fetch.
type FetchResult struct {
	Name   string `json:"name"`
	URL    string `json:"url"`
	Path   string `json:"path"`
	Cached bool   `json:"cached"`
	Bytes  int    `json:"bytes"`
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

// Snapshot is a self-contained, offline-loaded mihomo configuration.
type Snapshot struct {
	ConfigPath  string
	Config      *config.Config
	Providers   map[string]*ProviderMeta
	stagingDir  string
	dnsPolicies []compiledDNSPolicy
}

// Close releases file watchers and deletes the temporary staging directory.
func (s *Snapshot) Close() error {
	if s == nil {
		return nil
	}
	var firstErr error
	if s.Config != nil {
		for _, rp := range s.Config.RuleProviders {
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

// Fetch downloads http rule-providers referenced by cfgPath into cacheDir.
func Fetch(ctx context.Context, cfgPath, cacheDir string, force bool, client *http.Client) ([]FetchResult, error) {
	if cacheDir == "" {
		return nil, errors.New("cache directory is required")
	}
	buf, err := os.ReadFile(cfgPath)
	if err != nil {
		return nil, err
	}
	rawCfg, err := config.UnmarshalRawConfig(buf)
	if err != nil {
		return nil, fmt.Errorf("unmarshal %s: %w", cfgPath, err)
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return nil, err
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}

	names := sortedKeys(rawCfg.RuleProvider)
	var results []FetchResult
	for _, name := range names {
		mapping := rawCfg.RuleProvider[name]
		rpType, _ := mapping["type"].(string)
		if rpType != "http" {
			continue
		}
		rawURL, _ := mapping["url"].(string)
		if rawURL == "" {
			return nil, fmt.Errorf("rule-provider %q has type=http without url", name)
		}
		dst := CachePath(cacheDir, rawURL)
		if !force {
			if info, statErr := os.Stat(dst); statErr == nil && info.Size() > 0 {
				results = append(results, FetchResult{
					Name:   name,
					URL:    rawURL,
					Path:   dst,
					Cached: true,
					Bytes:  int(info.Size()),
				})
				continue
			}
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return nil, fmt.Errorf("rule-provider %q request: %w", name, err)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("fetch rule-provider %q (%s): %w", name, rawURL, err)
		}
		body, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read rule-provider %q (%s): %w", name, rawURL, readErr)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("fetch rule-provider %q (%s): HTTP %d", name, rawURL, resp.StatusCode)
		}
		if err := writeFileAtomic(dst, body); err != nil {
			return nil, fmt.Errorf("write cache for %q: %w", name, err)
		}
		results = append(results, FetchResult{
			Name:   name,
			URL:    rawURL,
			Path:   dst,
			Cached: false,
			Bytes:  len(body),
		})
	}
	return results, nil
}

func writeFileAtomic(dst string, data []byte) error {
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

// LoadOptions configures offline loading of a mihomo YAML file.
type LoadOptions struct {
	ConfigPath string
	CacheDir   string
	RulesDir   string
}

// Load parses cfgPath completely offline using cached http rule-providers from cacheDir.
func Load(cfgPath, cacheDir string) (*Snapshot, error) {
	return LoadWithOptions(LoadOptions{
		ConfigPath: cfgPath,
		CacheDir:   cacheDir,
	})
}

// LoadWithOptions parses opts.ConfigPath offline using CacheDir and optional RulesDir fallback.
func LoadWithOptions(opts LoadOptions) (*Snapshot, error) {
	absCfg, err := filepath.Abs(opts.ConfigPath)
	if err != nil {
		return nil, err
	}
	buf, err := os.ReadFile(absCfg)
	if err != nil {
		return nil, err
	}
	rawCfg, err := config.UnmarshalRawConfig(buf)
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
	providersDir := filepath.Join(stagingDir, "providers")
	if err := os.MkdirAll(providersDir, 0o755); err != nil {
		return nil, err
	}

	metas, err := rewriteProviders(rawCfg, filepath.Dir(absCfg), opts.CacheDir, opts.RulesDir, stagingDir)
	if err != nil {
		return nil, err
	}
	sanitizeRawConfig(rawCfg)

	engineMu.Lock()
	defer engineMu.Unlock()
	prevHome := C.Path.HomeDir()
	prevLevel := log.Level()
	log.SetLevel(log.SILENT)
	defer log.SetLevel(prevLevel)
	C.SetHomeDir(stagingDir)
	cfg, parseErr := config.ParseRawConfig(rawCfg)
	C.SetHomeDir(prevHome)
	if parseErr != nil {
		return nil, fmt.Errorf("parse %s: %w", absCfg, parseErr)
	}

	snap := &Snapshot{
		ConfigPath: absCfg,
		Config:     cfg,
		Providers:  metas,
		stagingDir: stagingDir,
	}
	for _, name := range sortedKeys(cfg.RuleProviders) {
		rp := cfg.RuleProviders[name]
		if err := rp.Initial(); err != nil {
			_ = snap.Close()
			cleanupStaging = false
			return nil, fmt.Errorf("initial rule-provider %q: %w", name, err)
		}
		if err := populateProviderEntries(metas[name], rp); err != nil {
			_ = snap.Close()
			cleanupStaging = false
			return nil, fmt.Errorf("inspect rule-provider %q: %w", name, err)
		}
	}

	snap.dnsPolicies = compileDNSPolicies(cfg.DNS)
	cleanupStaging = false
	return snap, nil
}

func rewriteProviders(rawCfg *config.RawConfig, cfgDir, cacheDir, rulesDir, stagingDir string) (map[string]*ProviderMeta, error) {
	metas := make(map[string]*ProviderMeta, len(rawCfg.RuleProvider))
	names := sortedKeys(rawCfg.RuleProvider)
	for idx, name := range names {
		mapping := rawCfg.RuleProvider[name]
		origType, _ := mapping["type"].(string)
		behaviorStr, _ := mapping["behavior"].(string)
		behavior, err := P.ParseBehavior(behaviorStr)
		if err != nil {
			return nil, fmt.Errorf("rule-provider %q: %w", name, err)
		}
		formatStr, _ := mapping["format"].(string)
		format, err := P.ParseRuleFormat(formatStr)
		if err != nil {
			return nil, fmt.Errorf("rule-provider %q: %w", name, err)
		}

		meta := &ProviderMeta{
			Name:         name,
			OriginalType: origType,
			Behavior:     behavior,
			Format:       format,
		}

		switch origType {
		case "inline":
			if payload, ok := mapping["payload"]; ok {
				lines, err := toStringSlice(payload)
				if err != nil {
					return nil, fmt.Errorf("rule-provider %q payload: %w", name, err)
				}
				meta.InlinePayload = lines
			}
		case "http":
			rawURL, _ := mapping["url"].(string)
			meta.URL = rawURL
			var resolvedPath string
			if rulesDir != "" {
				if rawPath, _ := mapping["path"].(string); rawPath != "" {
					resolvedPath, _ = resolveRulesDirPath(rawPath, rulesDir)
				}
				if resolvedPath == "" {
					if base := urlPathBase(rawURL); base != "" {
						resolvedPath, _ = resolveRulesDirPath(base, rulesDir)
					}
				}
			}
			if resolvedPath == "" {
				if cacheDir == "" {
					return nil, fmt.Errorf("rule-provider %q (%s) requires -cache directory", name, rawURL)
				}
				cached := CachePath(cacheDir, rawURL)
				absCached, err := filepath.Abs(cached)
				if err != nil {
					return nil, err
				}
				if info, err := os.Stat(absCached); err != nil || info.IsDir() {
					return nil, fmt.Errorf("cached file missing for rule-provider %q (%s): run fetch first (expected %s)", name, rawURL, absCached)
				}
				resolvedPath = absCached
			}
			relStage := filepath.Join("providers", fmt.Sprintf("%03d_%s", idx, sanitizeFilename(name)))
			if err := os.Symlink(resolvedPath, filepath.Join(stagingDir, relStage)); err != nil {
				return nil, err
			}
			meta.LocalPath = resolvedPath
			rewriteToFileProvider(mapping, relStage)
		case "file":
			rawPath, _ := mapping["path"].(string)
			if rawPath == "" {
				return nil, fmt.Errorf("rule-provider %q has type=file without path", name)
			}
			absFile, ok := resolveFileProviderPath(rawPath, cfgDir, rulesDir)
			if !ok {
				return nil, fmt.Errorf("rule-provider %q file not found: %s", name, rawPath)
			}
			relStage := filepath.Join("providers", fmt.Sprintf("%03d_%s", idx, sanitizeFilename(name)))
			if err := os.Symlink(absFile, filepath.Join(stagingDir, relStage)); err != nil {
				return nil, err
			}
			meta.LocalPath = absFile
			rewriteToFileProvider(mapping, relStage)
		default:
			return nil, fmt.Errorf("rule-provider %q unsupported type %q", name, origType)
		}

		metas[name] = meta
	}
	return metas, nil
}

func urlPathBase(rawURL string) string {
	s := rawURL
	if q := strings.IndexAny(s, "?#"); q >= 0 {
		s = s[:q]
	}
	idx := strings.LastIndex(s, "/")
	if idx < 0 || idx+1 >= len(s) {
		return ""
	}
	return s[idx+1:]
}

func resolveRulesDirPath(rawPath, rulesDir string) (string, bool) {
	if rawPath == "" || rulesDir == "" {
		return "", false
	}
	return firstExistingFile([]string{
		filepath.Join(rulesDir, rawPath),
		filepath.Join(rulesDir, filepath.Base(rawPath)),
	})
}

func resolveFileProviderPath(rawPath, cfgDir, rulesDir string) (string, bool) {
	if filepath.IsAbs(rawPath) {
		return firstExistingFile([]string{rawPath})
	}
	if p, ok := firstExistingFile([]string{filepath.Join(cfgDir, rawPath)}); ok {
		return p, true
	}
	return resolveRulesDirPath(rawPath, rulesDir)
}

func firstExistingFile(candidates []string) (string, bool) {
	for _, c := range candidates {
		abs, err := filepath.Abs(c)
		if err != nil {
			continue
		}
		if info, err := os.Stat(abs); err == nil && !info.IsDir() {
			return abs, true
		}
	}
	return "", false
}

func rewriteToFileProvider(mapping map[string]any, relPath string) {
	mapping["type"] = "file"
	mapping["path"] = relPath
	mapping["interval"] = 0
	delete(mapping, "url")
	delete(mapping, "proxy")
	delete(mapping, "header")
}

func sanitizeRawConfig(rawCfg *config.RawConfig) {
	// Disable Linux-only router runtime hooks so configs parse identically on macOS/CI.
	rawCfg.Tailnet.Enable = false
	rawCfg.Profile.StoreSelected = false
	rawCfg.Profile.StoreFakeIP = false
	if cp := rawCfg.Tun.CapturePolicy; cp != nil {
		if len(cp.SourceInterfaces) > 0 {
			cp.SourceInterfaces = nil
			if len(cp.Sources) == 0 {
				cp.Sources = []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")}
			}
		}
	}
}

func populateProviderEntries(meta *ProviderMeta, rp P.RuleProvider) error {
	switch meta.Behavior {
	case P.Domain:
		dumper, ok := rp.Strategy().(interface{ DumpMrs(func(string) bool) })
		if !ok {
			return errors.New("domain strategy missing DumpMrs")
		}
		dumper.DumpMrs(func(key string) bool {
			meta.DomainEntries = append(meta.DomainEntries, key)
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
			meta.IPCidrEntries = append(meta.IPCidrEntries, p)
			return true
		})
		if parseErr != nil {
			return parseErr
		}
	case P.Classical:
		var lines []string
		if meta.OriginalType == "inline" {
			lines = meta.InlinePayload
		} else {
			buf, err := os.ReadFile(meta.LocalPath)
			if err != nil {
				return err
			}
			lines, err = parseRuleLines(buf, meta.Format)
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
			meta.ClassicalRules = append(meta.ClassicalRules, ClassicalEntry{
				Raw:      line,
				RuleType: parsed.RuleType(),
				TypeName: tp,
				Payload:  payload,
				Params:   params,
				Rule:     parsed,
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
		rawLines := strings.Split(string(buf), "\n")
		out := make([]string, 0, len(rawLines))
		for _, line := range rawLines {
			s := strings.TrimSpace(line)
			if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, "//") {
				continue
			}
			out = append(out, s)
		}
		return out, nil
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
			label := matcherLabel(p.Matcher)
			compiled = append(compiled, compiledDNSPolicy{
				label:   label,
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
	tunnel.SetMode(snap.Config.General.Mode)
	tunnel.UpdateProxies(snap.Config.Proxies, snap.Config.Providers)
	tunnel.UpdateRules(snap.Config.Rules, snap.Config.SubRules, snap.Config.RuleProviders)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
