package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/ashi009/mihomo-openwrt/mihomo/config/tools/rulekit"
	"github.com/spf13/cobra"
)

var errQuietFail = errors.New("quiet error")

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := newRootCmd().ExecuteContext(ctx); err != nil {
		if !errors.Is(err, errQuietFail) {
			fmt.Fprintf(os.Stderr, "rulekit: %v\n", err)
		}
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:           "rulekit",
		Short:         "Mihomo config verification harness backed by real mihomo matchers",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE:          helpAndFail,
	}
	cmd.AddCommand(newCheckCmd(), newMCPCmd())
	return cmd
}

func helpAndFail(cmd *cobra.Command, args []string) error {
	cmd.HelpFunc()(cmd, args)
	return errQuietFail
}

func defaultCacheDir() string {
	if dir, err := os.UserCacheDir(); err == nil && dir != "" {
		return filepath.Join(dir, "rulekit")
	}
	return ".rulekit-cache"
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func parseOverrides(rawList []string) ([]rulekit.URLOverride, error) {
	overrides := make([]rulekit.URLOverride, 0, len(rawList))
	for _, raw := range rawList {
		ov, err := rulekit.ParseURLOverride(raw)
		if err != nil {
			return nil, err
		}
		overrides = append(overrides, ov)
	}
	return overrides, nil
}

func formatTypeCounts(m map[string]int) string {
	keys := slices.Sorted(maps.Keys(m))
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, m[k]))
	}
	return strings.Join(parts, ",")
}
