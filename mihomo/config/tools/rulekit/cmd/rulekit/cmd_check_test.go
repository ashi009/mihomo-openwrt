package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ashi009/mihomo-openwrt/mihomo/config/tools/rulekit"
)

func TestCheckFlagsAndExitConditions(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "cfg.yaml")
	cfg := `
mode: rule
rules:
  - DOMAIN-SUFFIX,example.com,DIRECT
  - DOMAIN,sub.example.com,REJECT
  - MATCH,DIRECT
`
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Run("strict false keeps fail-on-shadowing active", func(t *testing.T) {
		var out bytes.Buffer
		cmd := newRootCmd()
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"check", "--config", cfgPath, "--strict=false", "--fail-on-shadowing", "--offline", "--json"})
		err := cmd.ExecuteContext(t.Context())
		if !errors.Is(err, errQuietFail) {
			t.Fatalf("expected errQuietFail, got %v", err)
		}
		var rep rulekit.CheckReport
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("unmarshal json output: %v", err)
		}
		if rep.Audit.Summary.ShadowingPairs != 1 {
			t.Fatalf("want 1 shadowing pair, got %+v", rep.Audit.Summary)
		}
	})

	t.Run("offline and refresh are mutually exclusive", func(t *testing.T) {
		cmd := newRootCmd()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"check", "--config", cfgPath, "--offline", "--refresh"})
		if err := cmd.ExecuteContext(t.Context()); err == nil {
			t.Fatal("expected error for --offline --refresh")
		}
	})

	t.Run("max-samples zero suppresses samples", func(t *testing.T) {
		var out bytes.Buffer
		cmd := newRootCmd()
		cmd.SetOut(&out)
		cmd.SetArgs([]string{"check", "--config", cfgPath, "--max-samples=0", "--offline", "--json"})
		if err := cmd.ExecuteContext(t.Context()); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var rep rulekit.CheckReport
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("unmarshal json output: %v", err)
		}
		if len(rep.Audit.Shadowing) != 1 || len(rep.Audit.Shadowing[0].Samples) != 0 {
			t.Fatalf("expected 0 samples, got %+v", rep.Audit.Shadowing)
		}
	})

	t.Run("negative max-samples rejected", func(t *testing.T) {
		cmd := newRootCmd()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"check", "--config", cfgPath, "--max-samples=-1", "--offline"})
		if err := cmd.ExecuteContext(t.Context()); err == nil {
			t.Fatal("expected error for negative --max-samples")
		}
	})
}
