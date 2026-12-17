package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/spf13/cobra"
)

var errQuietFail = errors.New("quiet error")

func main() {
	rootCmd := newRootCmd()
	if err := rootCmd.ExecuteContext(context.Background()); err != nil {
		if !errors.Is(err, errQuietFail) {
			fmt.Fprintf(os.Stderr, "rulekit: %v\n", err)
		}
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:           "rulekit",
		Short:         "Deterministic auditing, simulation, diffing, and .mrs compilation for mihomo rules",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE:          helpAndFail,
	}
	cmd.SetOut(os.Stdout)
	cmd.AddCommand(
		newFetchCmd(),
		newSimCmd(),
		newAuditCmd(),
		newDiffCmd(),
		newPackCmd(),
		newBuildCmd(),
		newServeCmd(),
	)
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

func formatTypeCounts(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, m[k]))
	}
	return strings.Join(parts, ",")
}
