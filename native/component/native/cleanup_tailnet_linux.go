//go:build linux && !no_tailnet

package native

import (
	"fmt"

	"github.com/metacubex/mihomo/log"
	"github.com/sagernet/netlink"
	"tailscale.com/wgengine/router"
	_ "tailscale.com/wgengine/router/osrouter"
)

func cleanupTailnet(enable bool, name string, add func(error)) {
	if !enable {
		return
	}
	if name == "" {
		name = "tailscale0"
	}
	router.CleanUp(func(f string, a ...any) { log.Debugln("[Native cleanup] "+f, a...) }, nil, name)
	// Upstream cleanup does not remove the policy routing rules.
	// Linux deletes interface routes when the TUN closes; remove its exact
	// standard policy rules too, without touching other owners' priorities.
	rules, err := netlink.RuleList(netlink.FAMILY_ALL)
	add(err)
	for _, r := range rules {
		owned := r.Priority == 5270 && r.Table == 52 || r.Mark == 0x80000 && r.Mask == 0xff0000 && (r.Priority == 5210 || r.Priority == 5230 || r.Priority == 5250)
		if owned {
			rule := netlink.NewRule()
			rule.Family, rule.Priority = r.Family, r.Priority
			rule.Mark, rule.Mask, rule.Table = r.Mark, r.Mask, r.Table
			// RuleList does not preserve the action in this netlink fork.
			// 5250 is unreachable, not a lookup in its decoded table 0.
			if r.Priority == 5250 {
				rule.Table = -1
			}
			if err := netlink.RuleDel(rule); err != nil {
				add(fmt.Errorf("delete tailnet rule %d: %w", r.Priority, err))
			}
		}
	}
	if link, err := netlink.LinkByName(name); err == nil {
		add(netlink.LinkDel(link))
	}
}
