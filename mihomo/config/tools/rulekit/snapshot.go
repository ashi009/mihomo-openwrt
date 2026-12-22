// Package rulekit loads Mihomo configurations and evaluates routing, DNS, and
// audit checks against Mihomo's real matchers.
//
// Snapshot operations serialize access to Mihomo's process-global C.Path,
// geodata URLs, and tunnel state through mihomoEngine. Mihomo's log level is
// silenced once per process to keep stdout clean for MCP stdio and avoid data
// races with proxy finalizers.
package rulekit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"mime"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/structure"
	"github.com/metacubex/mihomo/component/geodata"
	"github.com/metacubex/mihomo/component/trie"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/dns"
	// config.temporaryUpdateGeneral links to hub/executor via go:linkname.
	_ "github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/rules"
	RC "github.com/metacubex/mihomo/rules/common"
	RP "github.com/metacubex/mihomo/rules/provider"
	"github.com/metacubex/mihomo/tunnel"
	"gopkg.in/yaml.v3"
)

const httpFetchTimeout = 20 * time.Second

// mihomoEngine serializes access to Mihomo's process-global C.Path,
// geodata URLs, and tunnel state.
type mihomoEngine struct {
	mu              sync.Mutex
	silenceLogsOnce sync.Once
	active          *Snapshot
	prevMode        tunnel.TunnelMode
	hasPrevMode     bool
}

func (e *mihomoEngine) silenceLogs() {
	e.silenceLogsOnce.Do(func() {
		log.SetLevel(log.SILENT)
	})
}

var defaultEngine mihomoEngine

var errSnapshotClosed = errors.New("snapshot is closed")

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

// LoadOptions configures loading a Mihomo Snapshot.
type LoadOptions struct {
	ConfigPath   string
	CacheDir     string
	Overrides    []URLOverride
	Offline      bool
	ForceRefresh bool
}

type ruleProviderSpec struct {
	Type      string              `provider:"type"`
	Behavior  string              `provider:"behavior"`
	Path      string              `provider:"path,omitempty"`
	URL       string              `provider:"url,omitempty"`
	Proxy     string              `provider:"proxy,omitempty"`
	Format    string              `provider:"format,omitempty"`
	SizeLimit int64               `provider:"size-limit,omitempty"`
	Payload   []string            `provider:"payload,omitempty"`
	Header    map[string][]string `provider:"header,omitempty"`
}

type classicalEntry struct {
	raw      string
	ruleType C.RuleType
	typeName string
	rule     C.Rule
}

type providerMeta struct {
	name           string
	originalType   string
	behavior       P.RuleBehavior
	format         P.RuleFormat
	stagedPath     string
	inlinePayload  []string
	domainEntries  []string
	ipCIDREntries  []netip.Prefix
	classicalRules []classicalEntry
	rejectedRules  []string
}

type pendingCacheFile struct {
	providerName string
	rawURL       string
	cacheDst     string
	data         []byte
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

// SourceDigest records a local file path and the SHA-256 of the exact bytes loaded into a Snapshot.
type SourceDigest struct {
	Path   string
	SHA256 [sha256.Size]byte
}

// Snapshot holds a parsed Mihomo configuration and staged rule-providers.
// Calls against Snapshot serialize access to Mihomo's process-global tunnel state.
type Snapshot struct {
	engine            *mihomoEngine
	cfg               *config.Config
	ruleTexts         []string
	providers         map[string]*providerMeta
	stagingDir        string
	sourceDigests     []SourceDigest
	dnsPolicies       []compiledDNSPolicy
	hasAuditCache     bool
	auditCacheSamples int
	auditCacheReport  AuditReport
	closed            bool
}

type snapshotLoader struct {
	opts             LoadOptions
	absCfg           string
	cfgDir           string
	stagingDir       string
	rawCfg           *config.RawConfig
	ruleTexts        []string
	sourceDigests    []SourceDigest
	metas            map[string]*providerMeta
	pendingCache     []pendingCacheFile
	fetchedProviders map[string]string
}

// Load parses opts.ConfigPath into a Snapshot using URL overrides and cache/HTTP fetching.
// Local file proxy-providers are staged and initialized; remote HTTP proxy-providers are left
// un-fetched so checks never dial remote subscriptions.
func Load(ctx context.Context, opts LoadOptions) (*Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	absCfg, err := filepath.Abs(opts.ConfigPath)
	if err != nil {
		return nil, err
	}
	buf, err := os.ReadFile(absCfg)
	if err != nil {
		return nil, err
	}
	rawCfg, err := defaultEngine.unmarshalRawConfig(buf)
	if err != nil {
		return nil, fmt.Errorf("unmarshal %s: %w", absCfg, err)
	}

	stagingDir, err := os.MkdirTemp("", "rulekit-*")
	if err != nil {
		return nil, err
	}
	keepStaging := false
	defer func() {
		if !keepStaging {
			_ = os.RemoveAll(stagingDir)
		}
	}()
	if err := os.MkdirAll(filepath.Join(stagingDir, "providers"), 0o755); err != nil {
		return nil, err
	}

	l := &snapshotLoader{
		opts:             opts,
		absCfg:           absCfg,
		cfgDir:           filepath.Dir(absCfg),
		stagingDir:       stagingDir,
		rawCfg:           rawCfg,
		ruleTexts:        slices.Clone(rawCfg.Rule),
		sourceDigests:    []SourceDigest{{Path: absCfg, SHA256: sha256.Sum256(buf)}},
		metas:            make(map[string]*providerMeta, len(rawCfg.RuleProvider)),
		fetchedProviders: make(map[string]string),
	}
	if err := l.rewriteProviders(ctx); err != nil {
		return nil, err
	}
	if err := l.rewriteProxyProviders(); err != nil {
		return nil, err
	}
	l.sanitizeRawConfig()

	snap, err := defaultEngine.load(l)
	if err != nil {
		return nil, err
	}
	keepStaging = true

	// Publish fetched payloads to cache only after Mihomo has validated them.
	for _, entry := range l.pendingCache {
		if err := writeFileAtomic(entry.cacheDst, entry.data); err != nil {
			_ = snap.Close()
			return nil, fmt.Errorf("cache %s: %w", entry.cacheDst, err)
		}
	}
	return snap, nil
}

func (e *mihomoEngine) unmarshalRawConfig(buf []byte) (*config.RawConfig, error) {
	e.silenceLogs()
	e.mu.Lock()
	defer e.mu.Unlock()
	return config.UnmarshalRawConfig(buf)
}

func (e *mihomoEngine) load(l *snapshotLoader) (*Snapshot, error) {
	e.silenceLogs()
	e.mu.Lock()
	defer e.mu.Unlock()

	prevHome := C.Path.HomeDir()
	defer C.SetHomeDir(prevHome)
	C.SetHomeDir(l.stagingDir)

	if l.opts.Offline {
		defer disableGeodataDownloads()()
	}

	cfg, err := config.ParseRawConfig(l.rawCfg)
	if err != nil {
		if l.opts.Offline && isOfflineGeoError(err) {
			return nil, fmt.Errorf("offline mode: geodata database unavailable (%w)", err)
		}
		return nil, fmt.Errorf("parse %s: %w", l.absCfg, err)
	}

	sourceDigests := slices.Clone(l.sourceDigests)
	slices.SortFunc(sourceDigests, func(a, b SourceDigest) int {
		if c := strings.Compare(a.Path, b.Path); c != 0 {
			return c
		}
		return bytes.Compare(a.SHA256[:], b.SHA256[:])
	})
	sourceDigests = slices.Compact(sourceDigests)
	snap := &Snapshot{
		engine:        e,
		cfg:           cfg,
		ruleTexts:     l.ruleTexts,
		providers:     l.metas,
		stagingDir:    l.stagingDir,
		sourceDigests: sourceDigests,
	}
	for _, name := range slices.Sorted(maps.Keys(cfg.Providers)) {
		pp := cfg.Providers[name]
		if pp.VehicleType() == P.File {
			if err := pp.Initial(); err != nil {
				_ = closeProviders(cfg)
				return nil, fmt.Errorf("initial proxy-provider %q: %w", name, err)
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(cfg.RuleProviders)) {
		rp := cfg.RuleProviders[name]
		if err := rp.Initial(); err != nil {
			_ = closeProviders(cfg)
			return nil, fmt.Errorf("initial rule-provider %q: %w", name, err)
		}
		if rawURL, fetched := l.fetchedProviders[name]; fetched && rp.Count() == 0 {
			_ = closeProviders(cfg)
			return nil, fmt.Errorf("rule-provider %q: fetched payload from %s parsed 0 rules", name, rawURL)
		}
		if err := populateProviderEntries(l.metas[name], rp, l.opts.Offline); err != nil {
			_ = closeProviders(cfg)
			return nil, fmt.Errorf("inspect rule-provider %q: %w", name, err)
		}
	}

	policies, err := compileDNSPolicies(cfg.DNS)
	if err != nil {
		_ = closeProviders(cfg)
		return nil, fmt.Errorf("compile dns policies: %w", err)
	}
	snap.dnsPolicies = policies
	return snap, nil
}

func disableGeodataDownloads() func() {
	prevGeoIP := geodata.GeoIpUrl()
	prevMMDB := geodata.MmdbUrl()
	prevASN := geodata.ASNUrl()
	prevGeoSite := geodata.GeoSiteUrl()
	geodata.SetGeoIpUrl("offline://disabled")
	geodata.SetMmdbUrl("offline://disabled")
	geodata.SetASNUrl("offline://disabled")
	geodata.SetGeoSiteUrl("offline://disabled")
	return func() {
		geodata.SetGeoIpUrl(prevGeoIP)
		geodata.SetMmdbUrl(prevMMDB)
		geodata.SetASNUrl(prevASN)
		geodata.SetGeoSiteUrl(prevGeoSite)
	}
}

func isOfflineGeoError(err error) bool {
	return strings.Contains(err.Error(), "offline://disabled") || strings.Contains(err.Error(), `unsupported protocol scheme "offline"`)
}

func (e *mihomoEngine) withSnapshot(ctx context.Context, s *Snapshot, fn func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || s.engine == nil {
		return errSnapshotClosed
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if s.closed {
		return errSnapshotClosed
	}
	e.installLocked(s)
	return fn()
}

// SourceDigests returns the sorted, deduplicated local file paths and SHA-256 digests loaded into s.
func (s *Snapshot) SourceDigests() []SourceDigest {
	return slices.Clone(s.sourceDigests)
}

// Close clears global tunnel references held by this Snapshot, stops providers, and deletes staging files.
func (s *Snapshot) Close() error {
	if s == nil || s.engine == nil {
		return nil
	}
	return s.engine.closeSnapshot(s)
}

func (e *mihomoEngine) closeSnapshot(s *Snapshot) error {
	e.mu.Lock()
	if s.closed {
		e.mu.Unlock()
		return nil
	}
	s.closed = true
	if e.active == s {
		tunnel.UpdateRules(nil, nil, nil)
		tunnel.UpdateProxies(nil, nil)
		if e.hasPrevMode {
			tunnel.SetMode(e.prevMode)
			e.hasPrevMode = false
		}
		e.active = nil
	}
	cfg := s.cfg
	stagingDir := s.stagingDir
	s.cfg = nil
	s.hasAuditCache = false
	s.auditCacheReport = AuditReport{}
	e.mu.Unlock()

	var errs []error
	if err := closeProviders(cfg); err != nil {
		errs = append(errs, err)
	}
	if stagingDir != "" {
		if err := os.RemoveAll(stagingDir); err != nil {
			errs = append(errs, err)
		} else {
			e.mu.Lock()
			s.stagingDir = ""
			e.mu.Unlock()
		}
	}
	return errors.Join(errs...)
}

func closeProviders(cfg *config.Config) error {
	if cfg == nil {
		return nil
	}
	var errs []error
	for _, rp := range cfg.RuleProviders {
		if closer, ok := rp.(io.Closer); ok {
			if err := closer.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	for _, pp := range cfg.Providers {
		if closer, ok := pp.(io.Closer); ok {
			if err := closer.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

func (s *Snapshot) ruleText(idx int, rule C.Rule) string {
	if idx >= 0 && idx < len(s.ruleTexts) {
		return strings.TrimSpace(s.ruleTexts[idx])
	}
	if rule.Payload() != "" {
		return fmt.Sprintf("%s,%s,%s", rule.RuleType().String(), rule.Payload(), rule.Adapter())
	}
	return fmt.Sprintf("%s,%s", rule.RuleType().String(), rule.Adapter())
}

func cachePath(cacheDir, rawURL string, headers map[string][]string) string {
	h := sha256.New()
	_, _ = h.Write([]byte(rawURL))
	if len(headers) > 0 {
		canon := make(map[string][]string, len(headers))
		for k, vals := range headers {
			ck := textproto.CanonicalMIMEHeaderKey(k)
			canon[ck] = append(canon[ck], vals...)
		}
		for _, ck := range slices.Sorted(maps.Keys(canon)) {
			_, _ = h.Write([]byte{0})
			_, _ = h.Write([]byte(ck))
			for _, v := range canon[ck] {
				_, _ = h.Write([]byte{0})
				_, _ = h.Write([]byte(v))
			}
		}
	}
	prefix := hex.EncodeToString(h.Sum(nil)[:8])
	base := "rules"
	if u, err := url.Parse(rawURL); err == nil {
		if b := path.Base(u.Path); b != "." && b != "/" && b != "" {
			base = sanitizeFilename(b)
		}
	}
	if base == "" {
		base = "rules"
	}
	return filepath.Join(cacheDir, prefix+"_"+base)
}

func sanitizeFilename(s string) string {
	cleaned := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
			return r
		default:
			return '_'
		}
	}, s)
	return strings.Trim(cleaned, "._")
}

func fetchHTTPURL(ctx context.Context, rawURL string, headers map[string][]string, sizeLimit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	for k, vals := range headers {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	client := &http.Client{Timeout: httpFetchTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", rawURL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("fetch %s: unexpected status %s", rawURL, resp.Status)
	}
	if mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); strings.EqualFold(mediaType, "text/html") || strings.EqualFold(mediaType, "application/xhtml+xml") {
		return nil, fmt.Errorf("fetch %s: unexpected HTML response (%s)", rawURL, mediaType)
	}
	var reader io.Reader = resp.Body
	if sizeLimit > 0 {
		reader = io.LimitReader(resp.Body, sizeLimit+1)
	}
	buf, err := io.ReadAll(reader)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", rawURL, err)
	}
	if sizeLimit > 0 && int64(len(buf)) > sizeLimit {
		return nil, fmt.Errorf("fetch %s: response exceeds size-limit %d", rawURL, sizeLimit)
	}
	if len(bytes.TrimSpace(buf)) == 0 {
		return nil, fmt.Errorf("fetch %s: empty response body", rawURL)
	}
	head := strings.ToLower(string(bytes.TrimSpace(buf[:min(len(buf), 64)])))
	if strings.HasPrefix(head, "<!doctype html") || strings.HasPrefix(head, "<html") {
		return nil, fmt.Errorf("fetch %s: response body looks like HTML", rawURL)
	}
	return buf, nil
}

func matchURLOverride(rawURL string, overrides []URLOverride) (URLOverride, string, bool, error) {
	bestLen := -1
	var best URLOverride
	for _, ov := range overrides {
		if strings.HasPrefix(rawURL, ov.Prefix) && len(ov.Prefix) > bestLen {
			best = ov
			bestLen = len(ov.Prefix)
		}
	}
	if bestLen < 0 {
		return URLOverride{}, "", false, nil
	}
	rel := strings.TrimPrefix(rawURL, best.Prefix)
	if q := strings.IndexAny(rel, "?#"); q >= 0 {
		rel = rel[:q]
	}
	rel = strings.TrimLeft(rel, "/")
	if rel == "" {
		return best, "", true, fmt.Errorf("override %s=%s matched %s with empty relative path", best.Prefix, best.Dir, rawURL)
	}
	if strings.ContainsRune(rel, '\\') {
		return best, "", true, fmt.Errorf("override path rejected for %s: contains backslash", rawURL)
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return best, "", true, fmt.Errorf("override path escapes %s: %s", best.Dir, rawURL)
		}
	}
	return best, rel, true, nil
}

func (l *snapshotLoader) stageOverrideFile(rawURL string, idx int, name string, meta *providerMeta, mapping map[string]any) (bool, error) {
	ov, rel, matched, err := matchURLOverride(rawURL, l.opts.Overrides)
	if !matched || err != nil {
		return matched, err
	}
	absDir, err := filepath.Abs(ov.Dir)
	if err != nil {
		return true, err
	}
	root, err := os.OpenRoot(absDir)
	if err != nil {
		return true, fmt.Errorf("open override dir %s: %w", absDir, err)
	}
	defer func() { _ = root.Close() }()

	f, err := root.Open(rel)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return true, fmt.Errorf("override file missing for %s (expected %s)", rawURL, filepath.Join(absDir, filepath.FromSlash(rel)))
		}
		return true, fmt.Errorf("override path rejected for %s: %w", rawURL, err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return true, fmt.Errorf("stat override file for %s: %w", rawURL, err)
	}
	if info.IsDir() {
		return true, fmt.Errorf("override file is a directory for %s (expected %s)", rawURL, filepath.Join(absDir, filepath.FromSlash(rel)))
	}
	sum, err := l.stageProviderReader(f, idx, name, meta, mapping)
	if err != nil {
		return true, err
	}
	l.sourceDigests = append(l.sourceDigests, SourceDigest{
		Path:   filepath.Join(absDir, filepath.FromSlash(rel)),
		SHA256: sum,
	})
	return true, nil
}

func (l *snapshotLoader) rewriteProviders(ctx context.Context) error {
	dec := structure.NewDecoder(structure.Option{TagName: "provider", WeaklyTypedInput: true})

	for idx, name := range slices.Sorted(maps.Keys(l.rawCfg.RuleProvider)) {
		if err := ctx.Err(); err != nil {
			return err
		}
		mapping := l.rawCfg.RuleProvider[name]
		if mapping == nil {
			return fmt.Errorf("rule-provider %q: empty configuration", name)
		}
		var spec ruleProviderSpec
		if err := dec.Decode(mapping, &spec); err != nil {
			return fmt.Errorf("rule-provider %q: %w", name, err)
		}
		behavior, err := P.ParseBehavior(spec.Behavior)
		if err != nil {
			return fmt.Errorf("rule-provider %q invalid behavior %q: %w", name, spec.Behavior, err)
		}
		format, err := P.ParseRuleFormat(spec.Format)
		if err != nil {
			return fmt.Errorf("rule-provider %q invalid format %q: %w", name, spec.Format, err)
		}

		meta := &providerMeta{
			name:         name,
			originalType: spec.Type,
			behavior:     behavior,
			format:       format,
		}

		switch spec.Type {
		case "inline":
			meta.inlinePayload = slices.Clone(spec.Payload)
		case "http":
			matched, err := l.stageOverrideFile(spec.URL, idx, name, meta, mapping)
			if err != nil {
				return fmt.Errorf("rule-provider %q: %w", name, err)
			}
			if !matched {
				if spec.Proxy != "" {
					return fmt.Errorf("rule-provider %q: proxy %q is not supported by rulekit (use --override or pre-populate --cache)", name, spec.Proxy)
				}
				if l.opts.CacheDir == "" {
					return fmt.Errorf("rule-provider %q: cache directory is required for %s", name, spec.URL)
				}
				dst := cachePath(l.opts.CacheDir, spec.URL, spec.Header)
				cached := false
				if !l.opts.ForceRefresh {
					info, statErr := os.Stat(dst)
					if statErr == nil {
						if info.IsDir() {
							return fmt.Errorf("rule-provider %q: cache path is a directory: %s", name, dst)
						}
						if spec.SizeLimit > 0 && info.Size() > spec.SizeLimit {
							return fmt.Errorf("rule-provider %q: cached file exceeds size-limit %d", name, spec.SizeLimit)
						}
						if info.Size() > 0 {
							f, err := os.Open(dst)
							if err != nil {
								return fmt.Errorf("rule-provider %q: open cache %s: %w", name, dst, err)
							}
							sum, err := l.stageProviderReader(f, idx, name, meta, mapping)
							_ = f.Close()
							if err != nil {
								return fmt.Errorf("stage rule-provider %q: %w", name, err)
							}
							l.sourceDigests = append(l.sourceDigests, SourceDigest{
								Path:   dst,
								SHA256: sum,
							})
							cached = true
						}
					} else if !errors.Is(statErr, fs.ErrNotExist) {
						return fmt.Errorf("rule-provider %q: stat cache %s: %w", name, dst, statErr)
					}
				}
				if !cached {
					if l.opts.Offline {
						return fmt.Errorf("rule-provider %q: offline mode: cached file missing for %s (expected %s)", name, spec.URL, dst)
					}
					data, err := fetchHTTPURL(ctx, spec.URL, spec.Header, spec.SizeLimit)
					if err != nil {
						return fmt.Errorf("rule-provider %q: %w", name, err)
					}
					sum, err := l.stageProviderReader(bytes.NewReader(data), idx, name, meta, mapping)
					if err != nil {
						return fmt.Errorf("stage rule-provider %q: %w", name, err)
					}
					l.sourceDigests = append(l.sourceDigests, SourceDigest{
						Path:   dst,
						SHA256: sum,
					})
					l.pendingCache = append(l.pendingCache, pendingCacheFile{
						providerName: name,
						rawURL:       spec.URL,
						cacheDst:     dst,
						data:         data,
					})
					l.fetchedProviders[name] = spec.URL
				}
			}
		case "file":
			if spec.Path == "" {
				return fmt.Errorf("rule-provider %q has type=file without path", name)
			}
			filePath := spec.Path
			if !filepath.IsAbs(filePath) {
				filePath = filepath.Join(l.cfgDir, spec.Path)
			}
			info, err := os.Stat(filePath)
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					return fmt.Errorf("rule-provider %q file not found: %s", name, filePath)
				}
				return fmt.Errorf("rule-provider %q stat %s: %w", name, filePath, err)
			}
			if info.IsDir() {
				return fmt.Errorf("rule-provider %q path is a directory: %s", name, filePath)
			}
			f, err := os.Open(filePath)
			if err != nil {
				return fmt.Errorf("rule-provider %q open %s: %w", name, filePath, err)
			}
			sum, err := l.stageProviderReader(f, idx, name, meta, mapping)
			_ = f.Close()
			if err != nil {
				return fmt.Errorf("stage rule-provider %q: %w", name, err)
			}
			l.sourceDigests = append(l.sourceDigests, SourceDigest{
				Path:   filePath,
				SHA256: sum,
			})
		default:
			return fmt.Errorf("rule-provider %q unsupported type %q", name, spec.Type)
		}

		l.metas[name] = meta
	}
	return nil
}

func (l *snapshotLoader) stageProviderReader(r io.Reader, idx int, name string, meta *providerMeta, mapping map[string]any) ([sha256.Size]byte, error) {
	relStage := filepath.Join("providers", fmt.Sprintf("%03d_%s", idx, sanitizeFilename(name)))
	dstPath := filepath.Join(l.stagingDir, relStage)
	sum, err := copyAndHashFile(r, dstPath)
	if err != nil {
		return sum, err
	}
	meta.stagedPath = dstPath
	mapping["type"] = "file"
	mapping["path"] = relStage
	mapping["interval"] = 0
	delete(mapping, "url")
	delete(mapping, "proxy")
	delete(mapping, "header")
	delete(mapping, "size-limit")
	return sum, nil
}

func copyAndHashFile(in io.Reader, dstPath string) (sum [sha256.Size]byte, err error) {
	out, err := os.Create(dstPath)
	if err != nil {
		return sum, err
	}
	defer func() {
		err = errors.Join(err, out.Close())
	}()
	h := sha256.New()
	if _, err = io.Copy(out, io.TeeReader(in, h)); err != nil {
		return sum, err
	}
	h.Sum(sum[:0])
	return sum, nil
}

func writeFileAtomic(dst string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".tmp-*")
	if err != nil {
		return err
	}
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
	}()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dst)
}

func (l *snapshotLoader) rewriteProxyProviders() error {
	if len(l.rawCfg.ProxyProvider) == 0 {
		return nil
	}
	stageSubdir := filepath.Join(l.stagingDir, "proxy-providers")
	for idx, name := range slices.Sorted(maps.Keys(l.rawCfg.ProxyProvider)) {
		mapping := l.rawCfg.ProxyProvider[name]
		if mapping == nil {
			return fmt.Errorf("proxy-provider %q: empty configuration", name)
		}
		mapping["interval"] = 0
		if hc, ok := mapping["health-check"].(map[string]any); ok {
			hc["enable"] = false
		}
		tp, _ := mapping["type"].(string)
		if tp != "file" {
			continue
		}
		rawPath, _ := mapping["path"].(string)
		if rawPath == "" {
			return fmt.Errorf("proxy-provider %q has type=file without path", name)
		}
		filePath := rawPath
		if !filepath.IsAbs(filePath) {
			filePath = filepath.Join(l.cfgDir, rawPath)
		}
		info, err := os.Stat(filePath)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("proxy-provider %q file not found: %s", name, filePath)
			}
			return fmt.Errorf("proxy-provider %q stat %s: %w", name, filePath, err)
		}
		if info.IsDir() {
			return fmt.Errorf("proxy-provider %q path is a directory: %s", name, filePath)
		}
		if err := os.MkdirAll(stageSubdir, 0o755); err != nil {
			return err
		}
		relStage := filepath.Join("proxy-providers", fmt.Sprintf("%03d_%s", idx, sanitizeFilename(name)))
		f, err := os.Open(filePath)
		if err != nil {
			return fmt.Errorf("proxy-provider %q open %s: %w", name, filePath, err)
		}
		sum, err := copyAndHashFile(f, filepath.Join(l.stagingDir, relStage))
		_ = f.Close()
		if err != nil {
			return fmt.Errorf("stage proxy-provider %q: %w", name, err)
		}
		l.sourceDigests = append(l.sourceDigests, SourceDigest{
			Path:   filePath,
			SHA256: sum,
		})
		mapping["path"] = relStage
	}
	return nil
}

func (l *snapshotLoader) sanitizeRawConfig() {
	l.rawCfg.Tailnet.Enable = false
	l.rawCfg.Profile.StoreSelected = false
	l.rawCfg.Profile.StoreFakeIP = false
	l.rawCfg.GeoAutoUpdate = false
	if l.opts.Offline {
		l.rawCfg.GeoXUrl = config.RawGeoXUrl{
			GeoIp:   "offline://disabled",
			Mmdb:    "offline://disabled",
			ASN:     "offline://disabled",
			GeoSite: "offline://disabled",
		}
	}
	if cp := l.rawCfg.Tun.CapturePolicy; cp != nil {
		if len(cp.SourceInterfaces) > 0 {
			cp.SourceInterfaces = nil
			if len(cp.Sources) == 0 {
				cp.Sources = []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")}
			}
		}
	}
}

type mrsDumper interface {
	DumpMrs(func(string) bool)
}

func populateProviderEntries(meta *providerMeta, rp P.RuleProvider, offline bool) error {
	switch meta.behavior {
	case P.Domain:
		dumper, ok := rp.Strategy().(mrsDumper)
		if !ok {
			return errors.New("domain strategy missing DumpMrs")
		}
		dumper.DumpMrs(func(key string) bool {
			meta.domainEntries = append(meta.domainEntries, key)
			return true
		})
	case P.IPCIDR:
		dumper, ok := rp.Strategy().(mrsDumper)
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
			buf, err := os.ReadFile(meta.stagedPath)
			if err != nil {
				return err
			}
			lines, err = parseRuleLines(buf, meta.format)
			if err != nil {
				return err
			}
		}
		for _, line := range lines {
			if line == "" {
				continue
			}
			tp, payload, _, params := RC.ParseRulePayload(line, false)
			switch tp {
			case "MATCH", "RULE-SET", "SUB-RULE":
				meta.rejectedRules = append(meta.rejectedRules, line)
				continue
			}
			parsed, err := rules.ParseRule(tp, payload, "", params, nil)
			if err != nil {
				if offline && isOfflineGeoError(err) {
					return fmt.Errorf("offline mode: classical rule %q requires remote geodata: %w", line, err)
				}
				meta.rejectedRules = append(meta.rejectedRules, line)
				continue
			}
			meta.classicalRules = append(meta.classicalRules, classicalEntry{
				raw:      line,
				ruleType: parsed.RuleType(),
				typeName: tp,
				rule:     parsed,
			})
		}
	}
	return nil
}

// parseRuleLines mirrors Mihomo's rules/provider.rulesParse semantics so audit
// counts and classical entries match what Mihomo actually loads.
func parseRuleLines(buf []byte, format P.RuleFormat) ([]string, error) {
	switch format {
	case P.TextRule:
		var out []string
		for line := range strings.Lines(string(buf)) {
			s := strings.TrimSpace(line)
			if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, "//") {
				continue
			}
			out = append(out, s)
		}
		return out, nil
	case P.YamlRule:
		var out []string
		var header bytes.Buffer
		var schema RP.RulePayload
		headerLen := 0
		s := 0
		for s < len(buf) {
			line := buf[s:]
			if i := bytes.IndexByte(line, '\n'); i >= 0 {
				line = buf[s : s+i+1]
				s += i + 1
			} else {
				s = len(buf)
				if headerLen == 0 {
					return nil, RP.ErrNoPayload
				}
			}
			trimLine := bytes.TrimSpace(line)
			if len(trimLine) == 0 || trimLine[0] == '#' {
				continue
			}
			header.Write(line)
			if headerLen == 0 {
				headerLen = header.Len()
				header.WriteString("  - ''")
				schema = RP.RulePayload{}
				err := yaml.Unmarshal(header.Bytes(), &schema)
				header.Truncate(headerLen)
				if err == nil && (len(schema.Rules) > 0 || len(schema.Payload) > 0) {
					continue
				}
				header.Reset()
				headerLen = 0
				continue
			}
			schema = RP.RulePayload{}
			err := yaml.Unmarshal(header.Bytes(), &schema)
			header.Truncate(headerLen)
			if err != nil {
				continue
			}
			var str string
			if len(schema.Rules) > 0 {
				str = schema.Rules[0]
			}
			if len(schema.Payload) > 0 {
				str = schema.Payload[0]
			}
			if str != "" {
				out = append(out, str)
			}
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported rule format for text/yaml parsing: %s", format.String())
	}
}

func compileDNSPolicies(dnsCfg *config.DNS) ([]compiledDNSPolicy, error) {
	if dnsCfg == nil || len(dnsCfg.NameServerPolicy) == 0 {
		return nil, nil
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
		if err := currentTrie.Insert(p.Domain, dnsPolicyTarget{
			label:   p.Domain,
			servers: servers,
		}); err != nil {
			return nil, fmt.Errorf("insert dns policy %q: %w", p.Domain, err)
		}
	}
	flushTrie()
	return compiled, nil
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
		case "", "https":
			s = ns.Addr
		case "system":
			s = "system"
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

func (e *mihomoEngine) installLocked(snap *Snapshot) {
	if !e.hasPrevMode {
		e.prevMode = tunnel.Mode()
		e.hasPrevMode = true
	}
	e.active = snap
	tunnel.SetMode(snap.cfg.General.Mode)
	tunnel.UpdateProxies(snap.cfg.Proxies, snap.cfg.Providers)
	tunnel.UpdateRules(snap.cfg.Rules, snap.cfg.SubRules, snap.cfg.RuleProviders)
}
