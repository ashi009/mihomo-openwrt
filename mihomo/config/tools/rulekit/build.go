package rulekit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Manifest declares upstream sources and compiled intent-based .mrs rule-sets.
type Manifest struct {
	Sources map[string]ManifestSource `yaml:"sources"`
	Sets    []ManifestSet             `yaml:"sets"`
}

// ManifestSource describes one upstream rule-set URL and its intended role.
type ManifestSource struct {
	URL    string `yaml:"url"`
	Format string `yaml:"format,omitempty"`
	Intent string `yaml:"intent,omitempty"`
}

// ManifestSet describes one compiled .mrs output produced by composing sources, inline overrides, and exclusions.
type ManifestSet struct {
	Name          string   `yaml:"name"`
	Behavior      string   `yaml:"behavior"`
	Intent        string   `yaml:"intent,omitempty"`
	Inputs        []string `yaml:"inputs,omitempty"`
	Inline        []string `yaml:"inline,omitempty"`
	Excludes      []string `yaml:"excludes,omitempty"`
	ExcludeInline []string `yaml:"exclude_inline,omitempty"`
}

// BuildOptions configures compiling a Manifest into .mrs binaries and manifest.json.
type BuildOptions struct {
	ManifestPath string
	CacheDir     string
	OutDir       string
	Offline      bool
	ForceFetch   bool
	Client       *http.Client
}

// BuildArtifact summarizes one compiled .mrs file written by Build.
type BuildArtifact struct {
	Name           string         `json:"name"`
	Behavior       string         `json:"behavior"`
	Intent         string         `json:"intent,omitempty"`
	File           string         `json:"file"`
	Bytes          int64          `json:"bytes"`
	SHA256         string         `json:"sha256"`
	Count          int            `json:"count"`
	PrunedOrMerged int            `json:"pruned_or_merged"`
	DroppedCounts  map[string]int `json:"dropped_counts,omitempty"`
	DroppedSamples []string       `json:"dropped_samples,omitempty"`
}

// BuildReport records all artifacts emitted by Build and is written as manifest.json.
type BuildReport struct {
	GeneratedAt string          `json:"generated_at"`
	Artifacts   []BuildArtifact `json:"artifacts"`
}

// Build fetches referenced sources (unless Offline), compiles every ManifestSet into .mrs, and writes manifest.json.
func Build(ctx context.Context, opts BuildOptions) (BuildReport, error) {
	if opts.ManifestPath == "" {
		return BuildReport{}, errors.New("manifest path is required")
	}
	if opts.CacheDir == "" {
		return BuildReport{}, errors.New("cache directory is required")
	}
	if opts.OutDir == "" {
		return BuildReport{}, errors.New("output directory is required")
	}

	raw, err := os.ReadFile(opts.ManifestPath)
	if err != nil {
		return BuildReport{}, err
	}
	var m Manifest
	if err := yaml.Unmarshal(raw, &m); err != nil {
		return BuildReport{}, fmt.Errorf("parse manifest %s: %w", opts.ManifestPath, err)
	}
	if len(m.Sets) == 0 {
		return BuildReport{}, errors.New("manifest defines no sets")
	}

	if err := os.MkdirAll(opts.CacheDir, 0o755); err != nil {
		return BuildReport{}, err
	}
	if err := os.MkdirAll(opts.OutDir, 0o755); err != nil {
		return BuildReport{}, err
	}

	client := opts.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}

	sourcePaths, err := ensureManifestSources(ctx, m.Sources, opts.CacheDir, opts.Offline, opts.ForceFetch, client)
	if err != nil {
		return BuildReport{}, err
	}

	inlineDir, err := os.MkdirTemp("", "rulekit-build-*")
	if err != nil {
		return BuildReport{}, err
	}
	defer func() { _ = os.RemoveAll(inlineDir) }()

	builtPaths := make(map[string]string, len(m.Sets))
	report := BuildReport{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Artifacts:   make([]BuildArtifact, 0, len(m.Sets)),
	}

	for idx, set := range m.Sets {
		if set.Name == "" {
			return BuildReport{}, fmt.Errorf("set[%d] missing name", idx)
		}
		if _, exists := m.Sources[set.Name]; exists {
			return BuildReport{}, fmt.Errorf("set %q collides with a source name", set.Name)
		}
		if _, exists := builtPaths[set.Name]; exists {
			return BuildReport{}, fmt.Errorf("duplicate set %q", set.Name)
		}

		behavior := strings.ToLower(strings.TrimSpace(set.Behavior))
		if behavior != "domain" && behavior != "ipcidr" {
			return BuildReport{}, fmt.Errorf("set %q: unsupported behavior %q (want domain or ipcidr)", set.Name, set.Behavior)
		}

		var inputs []PackInput
		for _, ref := range set.Inputs {
			in, err := resolveManifestRef(ref, m.Sources, sourcePaths, builtPaths)
			if err != nil {
				return BuildReport{}, fmt.Errorf("set %q input: %w", set.Name, err)
			}
			inputs = append(inputs, in)
		}
		if len(set.Inline) > 0 {
			inlinePath := filepath.Join(inlineDir, fmt.Sprintf("%03d_%s.txt", idx, sanitizeFilename(set.Name)))
			if err := os.WriteFile(inlinePath, []byte(strings.Join(set.Inline, "\n")+"\n"), 0o644); err != nil {
				return BuildReport{}, err
			}
			inputs = append(inputs, PackInput{Path: inlinePath, Format: behavior})
		}
		if len(inputs) == 0 {
			return BuildReport{}, fmt.Errorf("set %q has neither inputs nor inline entries", set.Name)
		}

		var excludes []string
		for _, ref := range set.Excludes {
			ex, err := resolveManifestRef(ref, m.Sources, sourcePaths, builtPaths)
			if err != nil {
				return BuildReport{}, fmt.Errorf("set %q exclude: %w", set.Name, err)
			}
			excludes = append(excludes, ex.Path)
		}
		if len(set.ExcludeInline) > 0 {
			excludeInlinePath := filepath.Join(inlineDir, fmt.Sprintf("%03d_%s_exclude.txt", idx, sanitizeFilename(set.Name)))
			if err := os.WriteFile(excludeInlinePath, []byte(strings.Join(set.ExcludeInline, "\n")+"\n"), 0o644); err != nil {
				return BuildReport{}, err
			}
			excludes = append(excludes, excludeInlinePath)
		}

		outFile := set.Name + ".mrs"
		outPath := filepath.Join(opts.OutDir, outFile)
		packOpts := PackOptions{
			Inputs:       inputs,
			ExcludePaths: excludes,
			MaxSamples:   20,
		}
		if behavior == "domain" {
			packOpts.DomainOut = outPath
		} else {
			packOpts.IPOut = outPath
		}

		packRes, err := Pack(packOpts)
		if err != nil {
			return BuildReport{}, fmt.Errorf("build set %q: %w", set.Name, err)
		}

		size, sumHex, err := fileDigest(outPath)
		if err != nil {
			return BuildReport{}, fmt.Errorf("stat/hash %s: %w", outPath, err)
		}

		count := packRes.DomainCount
		pruned := packRes.DomainPruned
		if behavior == "ipcidr" {
			count = packRes.IPCount
			pruned = packRes.IPMerged
		}

		builtPaths[set.Name] = outPath
		report.Artifacts = append(report.Artifacts, BuildArtifact{
			Name:           set.Name,
			Behavior:       behavior,
			Intent:         set.Intent,
			File:           outFile,
			Bytes:          size,
			SHA256:         sumHex,
			Count:          count,
			PrunedOrMerged: pruned,
			DroppedCounts:  packRes.DroppedCounts,
			DroppedSamples: packRes.DroppedSamples,
		})
	}

	manifestJSON, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return BuildReport{}, err
	}
	manifestJSON = append(manifestJSON, '\n')
	if err := writeFileAtomic(filepath.Join(opts.OutDir, "manifest.json"), manifestJSON); err != nil {
		return BuildReport{}, err
	}
	return report, nil
}

func ensureManifestSources(ctx context.Context, sources map[string]ManifestSource, cacheDir string, offline, force bool, client *http.Client) (map[string]string, error) {
	paths := make(map[string]string, len(sources))
	for _, name := range sortedKeys(sources) {
		src := sources[name]
		if src.URL == "" {
			return nil, fmt.Errorf("source %q missing url", name)
		}
		dst := CachePath(cacheDir, src.URL)
		if !force {
			if info, err := os.Stat(dst); err == nil && info.Size() > 0 {
				paths[name] = dst
				continue
			}
		}
		if offline {
			return nil, fmt.Errorf("offline mode: cached source %q missing (%s)", name, dst)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.URL, nil)
		if err != nil {
			return nil, fmt.Errorf("source %q request: %w", name, err)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("fetch source %q (%s): %w", name, src.URL, err)
		}
		body, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read source %q (%s): %w", name, src.URL, readErr)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("fetch source %q (%s): HTTP %d", name, src.URL, resp.StatusCode)
		}
		if err := writeFileAtomic(dst, body); err != nil {
			return nil, fmt.Errorf("cache source %q: %w", name, err)
		}
		paths[name] = dst
	}
	return paths, nil
}

func resolveManifestRef(ref string, sources map[string]ManifestSource, sourcePaths, builtPaths map[string]string) (PackInput, error) {
	if p, ok := builtPaths[ref]; ok {
		return PackInput{Path: p, Format: "mrs"}, nil
	}
	if p, ok := sourcePaths[ref]; ok {
		fmtStr := sources[ref].Format
		if fmtStr == "" {
			fmtStr = "auto"
		}
		return PackInput{Path: p, Format: fmtStr}, nil
	}
	return PackInput{}, fmt.Errorf("unknown source or previously built set %q", ref)
}

func fileDigest(path string) (int64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}
