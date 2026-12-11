//go:build linux

package native

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/nftables"
	tun "github.com/metacubex/sing-tun"
	"github.com/sagernet/netlink"
	"golang.org/x/sys/unix"
	"gopkg.in/yaml.v3"
)

// Lock is shared by supervised startup and offline cleanup. Cleanup must never
// remove a running instance's routes. The lock lasts for the process lifetime.
func Lock(home string) (*os.File, error) {
	if err := os.MkdirAll(home, 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(home, ".service.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("native service is still running: %w", err)
	}
	return f, nil
}

// Cleanup uses the validated running config, not a possibly invalid new config.
// It is idempotent and is also run before respawn following SIGKILL or a panic.
func Cleanup(path string) error {
	var cfg struct {
		Tun     LC.Tun `yaml:"tun"`
		Tailnet struct {
			Enable    bool   `yaml:"enable"`
			Interface string `yaml:"interface"`
		} `yaml:"tailnet"`
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err = yaml.Unmarshal(b, &cfg); err != nil {
		return err
	}
	var errs []error
	add := func(err error) {
		if err != nil && !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ESRCH) && !errors.Is(err, unix.ENODEV) {
			errs = append(errs, err)
		}
	}
	if cfg.Tun.CapturePolicy != nil {
		if cfg.Tun.IPRoute2RuleIndex <= 0 || cfg.Tun.IPRoute2TableIndex <= 0 || cfg.Tun.Device == "" {
			return errors.New("cleanup requires explicit capture rule/table indices and device")
		}
		managed := cfg.Tun.CapturePolicy.PackageManagedTun(cfg.Tun.Device)
		if managed {
			if err := tun.SuspendCapture(tun.CaptureTableName); err != nil {
				return err
			}
		} else {
			nft, err := nftables.New()
			if err != nil {
				return err
			}
			tables, err := nft.ListTables()
			add(err)
			for _, t := range tables {
				if t.Name == tun.CaptureTableName && t.Family == nftables.TableFamilyINet {
					nft.DelTable(t)
					add(nft.Flush())
				}
			}
			nft.CloseLasting()
		}
		rules, err := netlink.RuleList(unix.AF_INET)
		add(err)
		for _, rule := range rules {
			if rule.Priority >= cfg.Tun.IPRoute2RuleIndex && rule.Priority <= cfg.Tun.IPRoute2RuleIndex+2 {
				r := netlink.NewRule()
				r.Family, r.Priority = rule.Family, rule.Priority
				if err := netlink.RuleDel(r); err != nil {
					add(fmt.Errorf("delete capture rule %d: %w", rule.Priority, err))
				}
			}
		}
		if link, err := netlink.LinkByName(cfg.Tun.Device); err == nil {
			if managed {
				// SIGKILL leaves routes on a persistent TUN. Only clear this
				// device's routes in the configured capture table.
				filter := &netlink.Route{Table: cfg.Tun.IPRoute2TableIndex, LinkIndex: link.Attrs().Index}
				routes, err := netlink.RouteListFiltered(netlink.FAMILY_ALL, filter, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_OIF)
				add(err)
				for _, route := range routes {
					add(netlink.RouteDel(&route))
				}
			} else {
				add(netlink.LinkDel(link))
			}
		}
		include := "/etc/nftables.d/0-mihomo-auto-redirect.nft"
		if err := os.Remove(include); err == nil {
			if fw4, err := exec.LookPath("fw4"); err == nil {
				out, err := exec.Command(fw4, "reload").CombinedOutput()
				if err != nil {
					add(fmt.Errorf("reload fw4: %w: %s", err, out))
				}
			}
		} else if !os.IsNotExist(err) {
			add(err)
		}
	}
	cleanupTailnet(cfg.Tailnet.Enable, cfg.Tailnet.Interface, add)
	return errors.Join(errs...)
}
