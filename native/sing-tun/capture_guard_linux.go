//go:build linux

package tun

import (
	"errors"
	"fmt"

	"github.com/metacubex/nftables"
	"golang.org/x/sys/unix"
)

// PackageManagedTun identifies the device reserved by the OpenWrt package.
func (p *CapturePolicy) PackageManagedTun(name string) bool {
	return p != nil && p.Firewall4Managed && name == "mihomo0"
}

func checkPersistentTun(fd int, name string) error {
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.TUNGETIFF, ifr); err != nil {
		return err
	}
	if ifr.Uint16()&unix.IFF_PERSIST == 0 {
		return fmt.Errorf("expected package-owned persistent TUN %s", name)
	}
	return nil
}

func guardChain(name string) bool {
	switch name {
	case "capture_guard", "capture_select", "capture_ports", "capture_dns", "capture_udp_reject":
		return true
	}
	return false
}

// Clear live interception on stop. During replacement also remove the old
// guard and provider sets in the same transaction as installing their
// replacements. Keep DNS elements in the kernel with their original deadlines.
func clearCaptureChains(nft *nftables.Conn, table *nftables.Table, replace bool) error {
	_, err := nft.ListTableOfFamily(table.Name, table.Family)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	chains, err := nft.ListChainsOfTableFamily(table.Family)
	if err != nil {
		return err
	}
	var remove []*nftables.Chain
	for _, c := range chains {
		if c.Table.Name == table.Name && (replace || !guardChain(c.Name)) {
			nft.FlushChain(c)
			remove = append(remove, c)
		}
	}
	for _, c := range remove {
		nft.DelChain(c)
	}
	if replace {
		sets, err := nft.GetSets(table)
		if err != nil {
			return err
		}
		for _, set := range sets {
			if !set.Anonymous && set.Name != dnsDirectSet && set.Name != dnsCaptureSet {
				nft.DelSet(set)
			}
		}
	}
	return nil
}

func SuspendCapture(name string) error {
	nft := &nftables.Conn{}
	table := &nftables.Table{Name: name, Family: nftables.TableFamilyINet}
	if err := clearCaptureChains(nft, table, false); err != nil {
		return err
	}
	return nft.Flush()
}
