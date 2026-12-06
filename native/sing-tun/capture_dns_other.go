//go:build !linux

package tun

import (
	"errors"
	"net/netip"
)

func UpdateCaptureDNS(_ string, _ map[netip.Addr]uint32, _ bool) error {
	return errors.New("DNS capture requires Linux nftables")
}

func FlushCaptureDNSDirect(_ string) error {
	return nil
}
