package rulekit

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// ServerOptions configures the rulekit HTTP API and optional static UI server.
type ServerOptions struct {
	ConfigA        string
	ConfigB        string
	CacheDir       string
	RulesDir       string
	RulesDirA      string
	RulesDirB      string
	StrictRulesDir bool
	ManifestPath   string
	AssertionsPath string
	StaticDir      string
	MaxSamples     int
	Offline        bool
}

// ConfigSummary describes non-secret metadata for a loaded configuration.
type ConfigSummary struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

// AssertionStatus combines a declared assertion with its live evaluation result.
type AssertionStatus struct {
	Assertion Assertion          `json:"assertion"`
	Passed    bool               `json:"passed"`
	Failures  []AssertionFailure `json:"failures,omitempty"`
	Result    Result             `json:"result"`
}

// ManifestView combines manifest intent metadata with compiled artifact metrics.
type ManifestView struct {
	GeneratedAt string            `json:"generated_at,omitempty"`
	Sources     []ManifestSourceV `json:"sources,omitempty"`
	Sets        []ManifestSetView `json:"sets,omitempty"`
}

// ManifestSourceV exposes an upstream rule source without mutable map ordering.
type ManifestSourceV struct {
	Name   string `json:"name"`
	URL    string `json:"url"`
	Format string `json:"format,omitempty"`
	Intent string `json:"intent,omitempty"`
}

// ManifestSetView merges declared intent/inputs/excludes with compiled .mrs metrics.
type ManifestSetView struct {
	Name           string         `json:"name"`
	Behavior       string         `json:"behavior"`
	Intent         string         `json:"intent,omitempty"`
	Inputs         []string       `json:"inputs,omitempty"`
	Inline         []string       `json:"inline,omitempty"`
	Excludes       []string       `json:"excludes,omitempty"`
	ExcludeInline  []string       `json:"exclude_inline,omitempty"`
	File           string         `json:"file,omitempty"`
	Bytes          int64          `json:"bytes,omitempty"`
	SHA256         string         `json:"sha256,omitempty"`
	Count          int            `json:"count,omitempty"`
	PrunedOrMerged int            `json:"pruned_or_merged,omitempty"`
	DroppedCounts  map[string]int `json:"dropped_counts,omitempty"`
}

// OverviewResponse is served at GET /api/overview without exposing proxy credentials.
type OverviewResponse struct {
	ConfigA    *ConfigSummary    `json:"config_a,omitempty"`
	ConfigB    ConfigSummary     `json:"config_b"`
	AuditA     *AuditReport      `json:"audit_a,omitempty"`
	AuditB     AuditReport       `json:"audit_b"`
	Diff       *DiffReport       `json:"diff,omitempty"`
	Manifest   *ManifestView     `json:"manifest,omitempty"`
	Assertions []AssertionStatus `json:"assertions,omitempty"`
}

// SimRequest decodes POST /api/sim payloads.
type SimRequest struct {
	Host    string            `json:"host"`
	IP      string            `json:"ip"`
	Port    uint16            `json:"port"`
	Network string            `json:"network"`
	All     *bool             `json:"all,omitempty"`
	Select  map[string]string `json:"select,omitempty"`
}

// SimResponse returns baseline (optional) and candidate simulation traces.
type SimResponse struct {
	A *Result `json:"a,omitempty"`
	B Result  `json:"b"`
}

// Server holds loaded rulekit snapshots and exposes domain and HTTP workbench handlers.
type Server struct {
	snapA     *Snapshot
	snapB     *Snapshot
	overview  OverviewResponse
	staticDir string
	mux       *http.ServeMux
}

// NewServer loads configured snapshots, precomputes overview metrics, and constructs a Server.
func NewServer(opts ServerOptions) (*Server, error) {
	if opts.ConfigB == "" {
		return nil, errors.New("ConfigB is required")
	}
	if opts.MaxSamples <= 0 {
		opts.MaxSamples = 100
	}

	rulesDirA := opts.RulesDirA
	if rulesDirA == "" {
		rulesDirA = opts.RulesDir
	}
	rulesDirB := opts.RulesDirB
	if rulesDirB == "" {
		rulesDirB = opts.RulesDir
	}

	var snapA *Snapshot
	var err error
	if opts.ConfigA != "" {
		snapA, err = LoadWithOptions(LoadOptions{
			ConfigPath:     opts.ConfigA,
			CacheDir:       opts.CacheDir,
			RulesDir:       rulesDirA,
			StrictRulesDir: opts.StrictRulesDir,
			Offline:        opts.Offline,
		})
		if err != nil {
			return nil, fmt.Errorf("load ConfigA: %w", err)
		}
	}

	snapB, err := LoadWithOptions(LoadOptions{
		ConfigPath:     opts.ConfigB,
		CacheDir:       opts.CacheDir,
		RulesDir:       rulesDirB,
		StrictRulesDir: opts.StrictRulesDir,
		Offline:        opts.Offline,
	})
	if err != nil {
		if snapA != nil {
			_ = snapA.Close()
		}
		return nil, fmt.Errorf("load ConfigB: %w", err)
	}

	srv := &Server{
		snapA:     snapA,
		snapB:     snapB,
		staticDir: opts.StaticDir,
		overview: OverviewResponse{
			ConfigB: ConfigSummary{
				Name: filepath.Base(opts.ConfigB),
				Path: snapB.ConfigPath,
			},
			AuditB: Audit(snapB, AuditOptions{MaxSamples: opts.MaxSamples}),
		},
	}
	if snapA != nil {
		auditA := Audit(snapA, AuditOptions{MaxSamples: opts.MaxSamples})
		diffReport := Diff(snapA, snapB, DiffOptions{MaxSamples: opts.MaxSamples})
		srv.overview.ConfigA = &ConfigSummary{
			Name: filepath.Base(opts.ConfigA),
			Path: snapA.ConfigPath,
		}
		srv.overview.AuditA = &auditA
		srv.overview.Diff = &diffReport
	}

	if opts.ManifestPath != "" {
		mv, err := loadManifestView(opts.ManifestPath, rulesDirB)
		if err != nil {
			_ = srv.Close()
			return nil, err
		}
		srv.overview.Manifest = mv
	}
	if opts.AssertionsPath != "" {
		statuses, err := evalAssertionsFile(snapB, opts.AssertionsPath)
		if err != nil {
			_ = srv.Close()
			return nil, err
		}
		srv.overview.Assertions = statuses
	}

	srv.mux = srv.buildMux()
	return srv, nil
}

// Close releases loaded snapshots and temporary staging directories.
func (s *Server) Close() error {
	var firstErr error
	if s.snapA != nil {
		firstErr = s.snapA.Close()
	}
	if s.snapB != nil {
		if err := s.snapB.Close(); firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Overview returns the precomputed audit, diff, manifest, and assertion overview.
func (s *Server) Overview() OverviewResponse {
	return s.overview
}

// Audit returns the audit report for the candidate configuration.
func (s *Server) Audit() AuditReport {
	return s.overview.AuditB
}

// Diff returns the semantic diff report between baseline and candidate, or nil when no baseline was loaded.
func (s *Server) Diff() *DiffReport {
	return s.overview.Diff
}

// Sim evaluates one query against the candidate snapshot and optional baseline snapshot.
func (s *Server) Sim(req SimRequest) (SimResponse, error) {
	all := true
	if req.All != nil {
		all = *req.All
	}
	q := Query{
		Host:            req.Host,
		IP:              req.IP,
		Port:            req.Port,
		Network:         req.Network,
		AllMatches:      all,
		SelectOverrides: req.Select,
	}
	resB, err := EvalChecked(s.snapB, q)
	if err != nil {
		return SimResponse{}, err
	}
	resp := SimResponse{B: resB}
	if s.snapA != nil {
		resA, err := EvalChecked(s.snapA, q)
		if err != nil {
			return SimResponse{}, err
		}
		resp.A = &resA
	}
	return resp, nil
}

// ServeHTTP dispatches HTTP API and optional static workbench requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) buildMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/overview", s.handleOverview)
	mux.HandleFunc("POST /api/sim", s.handleSim)
	if s.staticDir != "" {
		mux.Handle("/", spaFileHandler(s.staticDir))
	}
	return mux
}

func (s *Server) handleOverview(w http.ResponseWriter, _ *http.Request) {
	writeHTTPJSON(w, http.StatusOK, s.Overview())
}

func (s *Server) handleSim(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req SimRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeHTTPJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	resp, err := s.Sim(req)
	if err != nil {
		writeHTTPJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeHTTPJSON(w, http.StatusOK, resp)
}

func loadManifestView(manifestPath, rulesDir string) (*ManifestView, error) {
	buf, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("read manifest %s: %w", manifestPath, err)
	}
	var m Manifest
	if err := yaml.Unmarshal(buf, &m); err != nil {
		return nil, fmt.Errorf("parse manifest %s: %w", manifestPath, err)
	}

	artifacts := make(map[string]BuildArtifact)
	var generatedAt string
	if rulesDir != "" {
		reportPath := filepath.Join(rulesDir, "manifest.json")
		if rBuf, err := os.ReadFile(reportPath); err == nil {
			var rep BuildReport
			if err := json.Unmarshal(rBuf, &rep); err == nil {
				generatedAt = rep.GeneratedAt
				for _, a := range rep.Artifacts {
					artifacts[a.Name] = a
				}
			}
		}
	}

	sources := make([]ManifestSourceV, 0, len(m.Sources))
	for _, name := range sortedKeys(m.Sources) {
		s := m.Sources[name]
		sources = append(sources, ManifestSourceV{
			Name:   name,
			URL:    s.URL,
			Format: s.Format,
			Intent: s.Intent,
		})
	}

	sets := make([]ManifestSetView, 0, len(m.Sets))
	for _, s := range m.Sets {
		view := ManifestSetView{
			Name:          s.Name,
			Behavior:      s.Behavior,
			Intent:        s.Intent,
			Inputs:        s.Inputs,
			Inline:        s.Inline,
			Excludes:      s.Excludes,
			ExcludeInline: s.ExcludeInline,
		}
		if art, ok := artifacts[s.Name]; ok {
			view.File = art.File
			view.Bytes = art.Bytes
			view.SHA256 = art.SHA256
			view.Count = art.Count
			view.PrunedOrMerged = art.PrunedOrMerged
			view.DroppedCounts = art.DroppedCounts
		}
		sets = append(sets, view)
	}
	return &ManifestView{
		GeneratedAt: generatedAt,
		Sources:     sources,
		Sets:        sets,
	}, nil
}

func evalAssertionsFile(snap *Snapshot, path string) ([]AssertionStatus, error) {
	buf, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read assertions %s: %w", path, err)
	}
	cases, err := ParseAssertions(buf)
	if err != nil {
		return nil, fmt.Errorf("parse assertions %s: %w", path, err)
	}
	out := make([]AssertionStatus, 0, len(cases))
	for _, c := range cases {
		res := Eval(snap, Query{
			Host:            c.Host,
			IP:              c.IP,
			Port:            c.Port,
			Network:         c.Network,
			AllMatches:      true,
			SelectOverrides: c.Select,
		})
		failures := checkAssertion(c, res)
		out = append(out, AssertionStatus{
			Assertion: c,
			Passed:    len(failures) == 0,
			Failures:  failures,
			Result:    res,
		})
	}
	return out, nil
}

func spaFileHandler(staticDir string) http.Handler {
	fsys := http.Dir(staticDir)
	fileServer := http.FileServer(fsys)
	indexPath := filepath.Join(staticDir, "index.html")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clean := filepath.Clean(r.URL.Path)
		if clean == "/" || clean == "." {
			http.ServeFile(w, r, indexPath)
			return
		}
		rel := strings.TrimPrefix(clean, "/")
		target := filepath.Join(staticDir, rel)
		if info, err := os.Stat(target); err == nil && !info.IsDir() {
			fileServer.ServeHTTP(w, r)
			return
		}
		http.ServeFile(w, r, indexPath)
	})
}

func writeHTTPJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
