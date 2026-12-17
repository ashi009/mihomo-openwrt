package main

import (
	"fmt"
	"strings"

	"github.com/ashi009/mihomo-openwrt/mihomo/config/tools/rulekit"
	"github.com/spf13/cobra"
)

func newPackCmd() *cobra.Command {
	c := &packCmd{
		format:     "auto",
		maxSamples: 20,
	}
	cmd := &cobra.Command{
		Use:   "pack <input...>",
		Short: "Optimize and compile classical/text/yaml rules into .mrs binaries",
		Args:  cobra.MinimumNArgs(1),
		RunE:  c.run,
	}
	flags := cmd.Flags()
	flags.StringVar(&c.domainOut, "domain-out", "", "output .mrs path for domain rules")
	flags.StringVar(&c.ipOut, "ip-out", "", "output .mrs path for ipcidr rules")
	flags.StringVar(&c.format, "format", c.format, "input format: auto, classical, domain, ipcidr, mrs")
	flags.IntVar(&c.maxSamples, "max-samples", c.maxSamples, "max dropped samples to report")
	flags.StringArrayVar(&c.excludes, "exclude", nil, "rule file whose domains/IPs should be excluded (repeatable)")
	flags.BoolVar(&c.asJSON, "json", false, "output JSON")
	return cmd
}

type packCmd struct {
	domainOut  string
	ipOut      string
	format     string
	maxSamples int
	excludes   []string
	asJSON     bool
}

func (c *packCmd) run(cmd *cobra.Command, args []string) error {
	inputs := make([]rulekit.PackInput, 0, len(args))
	for _, p := range args {
		inputs = append(inputs, rulekit.PackInput{Path: p, Format: c.format})
	}

	res, err := rulekit.Pack(rulekit.PackOptions{
		Inputs:       inputs,
		ExcludePaths: c.excludes,
		DomainOut:    c.domainOut,
		IPOut:        c.ipOut,
		MaxSamples:   c.maxSamples,
	})
	if err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	if c.asJSON {
		return writeJSON(out, res)
	}
	_, _ = fmt.Fprintf(out, "Input entries: %d\n", res.InputEntries)
	if c.domainOut != "" {
		_, _ = fmt.Fprintf(out, "Domain .mrs:   %d entries (%d pruned) -> %s\n", res.DomainCount, res.DomainPruned, c.domainOut)
	}
	if c.ipOut != "" {
		_, _ = fmt.Fprintf(out, "IP-CIDR .mrs:  %d entries (%d merged) -> %s\n", res.IPCount, res.IPMerged, c.ipOut)
	}
	if len(res.DroppedCounts) > 0 {
		_, _ = fmt.Fprintf(out, "Dropped:       %s\n", formatTypeCounts(res.DroppedCounts))
		_, _ = fmt.Fprintf(out, "Samples:       %s\n", strings.Join(res.DroppedSamples, "; "))
	}
	return nil
}
