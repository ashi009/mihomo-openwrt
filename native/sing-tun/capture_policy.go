package tun

import (
	"fmt"
	"net/netip"
	"slices"
)

// CapturePolicy selects forwarded IPv4 TCP/UDP flows. DNS has its own scope
// and is redirected before destination exclusions. A nil policy is upstream
// behavior; an enabled policy never captures router-originated traffic.
type CapturePolicy struct {
	UDPBypassDestinations     []UDPBypassDestination `yaml:"udp-bypass-destinations" json:"udp-bypass-destinations,omitempty"`
	UDPRejectOutsideDNSBypass []uint16               `yaml:"udp-reject-outside-dns-bypass" json:"udp-reject-outside-dns-bypass,omitempty"`
	DNSBypassDomainSet        string                 `yaml:"dns-bypass-domain-set" json:"dns-bypass-domain-set,omitempty"`
	DNSBypassRules            bool                   `yaml:"dns-bypass-rules" json:"dns-bypass-rules,omitempty"`
	Firewall4Managed          bool                   `yaml:"firewall4-managed" json:"firewall4-managed"`
	SourceInterfaces          []string               `yaml:"source-interfaces" json:"source-interfaces"`
	Sources                   []netip.Prefix         `yaml:"sources" json:"sources"`
	DNS6Sources               []netip.Prefix         `yaml:"dns6-sources" json:"dns6-sources"`
	FakeIP                    netip.Prefix           `yaml:"fake-ip" json:"fake-ip"`
	Ports                     []uint16               `yaml:"ports" json:"ports"`
	UDPBypass                 []uint16               `yaml:"udp-bypass" json:"udp-bypass"`
	DNSPort                   uint16                 `yaml:"dns-port" json:"dns-port"`
	BypassMark                uint32                 `yaml:"bypass-mark" json:"bypass-mark"`
	BypassGIDs                []uint32               `yaml:"bypass-gids" json:"bypass-gids"`
	DNSBypassGIDs             []uint32               `yaml:"dns-bypass-gids" json:"dns-bypass-gids"`
}

// Port zero matches all UDP destination ports in the prefix.
type UDPBypassDestination struct {
	Prefix netip.Prefix `yaml:"prefix" json:"prefix"`
	Port   uint16       `yaml:"port" json:"port,omitempty"`
}

func (p *CapturePolicy) Validate() error {
	if p == nil {
		return nil
	}
	prefixes, err := InterfacePrefixes(p.SourceInterfaces)
	if err != nil {
		return err
	}
	for _, prefix := range prefixes {
		if !slices.Contains(p.Sources, prefix) {
			p.Sources = append(p.Sources, prefix)
		}
	}
	if len(p.Sources) == 0 || len(p.Ports) == 0 || p.DNSPort == 0 || p.BypassMark == 0 {
		return fmt.Errorf("capture-policy needs sources, ports, dns-port and bypass-mark")
	}
	dnsBypassEnabled := p.DNSBypassDomainSet != "" || p.DNSBypassRules
	if p.FakeIP.IsValid() || !dnsBypassEnabled {
		if !p.FakeIP.Addr().Is4() || p.FakeIP != p.FakeIP.Masked() {
			return fmt.Errorf("capture-policy needs a canonical IPv4 fake-ip prefix, dns-bypass-domain-set, or dns-bypass-rules")
		}
	}
	for _, group := range []struct {
		prefixes []netip.Prefix
		ipv4     bool
	}{{p.Sources, true}, {p.DNS6Sources, false}} {
		for _, prefix := range group.prefixes {
			if !prefix.IsValid() || prefix != prefix.Masked() || prefix.Addr().Is4() != group.ipv4 {
				return fmt.Errorf("invalid capture-policy source %s", prefix)
			}
		}
	}
	if len(p.UDPRejectOutsideDNSBypass) > 0 && !dnsBypassEnabled {
		return fmt.Errorf("udp-reject-outside-dns-bypass requires dns-bypass-domain-set or dns-bypass-rules")
	}
	for _, dest := range p.UDPBypassDestinations {
		if !dest.Prefix.Addr().Is4() || dest.Prefix != dest.Prefix.Masked() {
			return fmt.Errorf("invalid UDP bypass destination %s", dest.Prefix)
		}
	}
	for _, port := range p.UDPRejectOutsideDNSBypass {
		if slices.Contains(p.UDPBypass, port) {
			return fmt.Errorf("UDP port %d configured for both bypass and rejection", port)
		}
	}
	for _, ports := range [][]uint16{p.Ports, p.UDPBypass, p.UDPRejectOutsideDNSBypass} {
		for _, port := range ports {
			if port == 0 {
				return fmt.Errorf("zero capture-policy port")
			}
		}
	}
	return nil
}
