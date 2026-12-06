package tun

import (
	"net/netip"
	"time"

	"github.com/metacubex/nftables"
)

const (
	dnsDirectSet  = "dns4_direct"
	dnsCaptureSet = "dns4_capture"
)

func captureDNSSet(table *nftables.Table, name string) *nftables.Set {
	return &nftables.Set{Table: table, Name: name, KeyType: nftables.TypeIPAddr, HasTimeout: true}
}

// UpdateCaptureDNS publishes one DNS answer before its addresses reach the client.
func UpdateCaptureDNS(tableName string, ttls map[netip.Addr]uint32, direct bool) error {
	table := &nftables.Table{Name: tableName, Family: nftables.TableFamilyINet}
	target, other := captureDNSSet(table, dnsCaptureSet), captureDNSSet(table, dnsDirectSet)
	if direct {
		target, other = other, target
	}
	keys := make([]nftables.SetElement, 0, len(ttls))
	values := make([]nftables.SetElement, 0, len(ttls))
	for ip, ttl := range ttls {
		if ttl == 0 {
			ttl = 1
		}
		keys = append(keys, nftables.SetElement{Key: ip.AsSlice()})
		values = append(values, nftables.SetElement{Key: ip.AsSlice(), Timeout: time.Duration(ttl) * time.Second})
	}
	nft := &nftables.Conn{}
	// Older OpenWrt kernels have neither destroy-element nor TTL refresh on
	// add. Ensure each key exists before deleting it, all in one transaction.
	for _, set := range []*nftables.Set{other, target} {
		if err := nft.SetAddElements(set, values); err != nil {
			return err
		}
		if err := nft.SetDeleteElements(set, keys); err != nil {
			return err
		}
	}
	if err := nft.SetAddElements(target, values); err != nil {
		return err
	}
	return nft.Flush()
}

// FlushCaptureDNSDirect clears cached direct-bypass IPs after a dynamic selector change.
func FlushCaptureDNSDirect(tableName string) error {
	table := &nftables.Table{Name: tableName, Family: nftables.TableFamilyINet}
	nft := &nftables.Conn{}
	nft.FlushSet(captureDNSSet(table, dnsDirectSet))
	return nft.Flush()
}
