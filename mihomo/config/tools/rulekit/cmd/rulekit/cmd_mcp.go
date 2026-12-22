package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/ashi009/mihomo-openwrt/mihomo/config/tools/rulekit"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/spf13/cobra"
)

func newMCPCmd() *cobra.Command {
	c := &mcpCmd{
		cacheDir: defaultCacheDir(),
	}
	cmd := &cobra.Command{
		Use:   "mcp",
		Short: "Serve rulekit verification tools over MCP (stdio by default, or Streamable HTTP via --listen)",
		Args:  cobra.NoArgs,
		RunE:  c.run,
	}
	flags := cmd.Flags()
	flags.StringVar(&c.cfgPath, "config", "", "optional initial mihomo YAML config to pre-load")
	flags.StringVar(&c.cacheDir, "cache", c.cacheDir, "cache directory for remote rule-providers")
	flags.StringArrayVar(&c.overrides, "override", nil, "redirect remote URL prefix to local directory (<url-prefix>=<dir>, repeatable)")
	flags.BoolVar(&c.offline, "offline", false, "require rule-providers and geodata to load without network access")
	flags.StringVar(&c.listen, "listen", "", "optional HTTP listen address for Streamable HTTP MCP (/mcp); empty uses stdio")
	flags.BoolVar(&c.allowRemote, "allow-remote", false, "allow --listen on non-loopback addresses (unauthenticated endpoint accepting local file paths)")
	return cmd
}

type mcpCmd struct {
	cfgPath     string
	cacheDir    string
	overrides   []string
	offline     bool
	listen      string
	allowRemote bool
}

func validateListenAddr(addr string, allowRemote bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid --listen address %q: %w", addr, err)
	}
	if !allowRemote && !isLoopbackHost(host) {
		return fmt.Errorf("refusing to listen on non-loopback address %q without --allow-remote", addr)
	}
	return nil
}

func (c *mcpCmd) run(cmd *cobra.Command, _ []string) (retErr error) {
	if c.listen != "" {
		if err := validateListenAddr(c.listen, c.allowRemote); err != nil {
			return err
		}
	}
	overrides, err := parseOverrides(c.overrides)
	if err != nil {
		return err
	}
	svc := newMCPService(rulekit.LoadOptions{
		ConfigPath: c.cfgPath,
		CacheDir:   c.cacheDir,
		Overrides:  overrides,
		Offline:    c.offline,
	})
	stopCancel := context.AfterFunc(cmd.Context(), svc.cancel)
	defer stopCancel()
	defer func() {
		retErr = errors.Join(retErr, svc.Close())
	}()

	if c.cfgPath != "" {
		if _, err := svc.LoadConfig(cmd.Context(), LoadConfigInput{Config: c.cfgPath}); err != nil {
			return err
		}
	}

	if c.listen == "" {
		err := NewMCPServer(svc).Run(cmd.Context(), &mcp.StdioTransport{})
		if errors.Is(err, context.Canceled) && cmd.Context().Err() != nil {
			return nil
		}
		return err
	}

	ln, err := net.Listen("tcp", c.listen)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           NewMCPHTTPHandler(svc),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return cmd.Context() },
	}
	_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "rulekit MCP listening on http://%s/mcp\n", ln.Addr())

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-cmd.Context().Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		svc.cancel()
		return srv.Shutdown(shutdownCtx)
	}
}
