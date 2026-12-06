//go:build linux

package tun

import (
	"net/netip"

	"github.com/metacubex/nftables"
	"github.com/metacubex/nftables/binaryutil"
	"github.com/metacubex/nftables/expr"
	"go4.org/netipx"
	"golang.org/x/sys/unix"
)

// These chains run before both first-packet selection and conntrack mark
// restoration. Exempt traffic must not inherit a capture mark after reload.
func (r *autoRedirect) captureExclusions(nft *nftables.Conn, table *nftables.Table, chain *nftables.Chain) {
	if r.tunOptions.CapturePolicy == nil {
		return
	}
	nft.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictJump, Chain: "capture_select"}}})
}

func (r *autoRedirect) setupCapturePolicy(nft *nftables.Conn, table *nftables.Table) error {
	p := r.tunOptions.CapturePolicy
	if p == nil {
		return nil
	}
	add := func(c *nftables.Chain, matches []expr.Any, actions ...expr.Any) {
		nft.AddRule(&nftables.Rule{Table: table, Chain: c, Exprs: append(matches, append([]expr.Any{&expr.Counter{}}, actions...)...)})
	}
	// ACCEPT terminates this base-chain traversal without selecting the packet.
	// RETURN would resume the caller and accidentally capture an exception.
	bypass := &expr.Verdict{Kind: expr.VerdictAccept}
	meta := func(key expr.MetaKey, data []byte, invert bool) []expr.Any {
		op := expr.CmpOpEq
		if invert {
			op = expr.CmpOpNeq
		}
		return []expr.Any{&expr.Meta{Key: key, Register: 1}, &expr.Cmp{Op: op, Register: 1, Data: data}}
	}
	proto := func(n byte) []expr.Any { return meta(expr.MetaKeyL4PROTO, []byte{n}, false) }
	port := func(n uint16) []expr.Any {
		return []expr.Any{&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: binaryutil.BigEndian.PutUint16(n)}}
	}
	policy := nft.AddChain(&nftables.Chain{Table: table, Name: "capture_select"})
	if p.PackageManagedTun(r.tunOptions.Name) {
		// The same classifier decides which packets may leave by ordinary
		// forwarding when the TUN route or its policy rule disappears.
		guard := nft.AddChain(&nftables.Chain{Table: table, Name: "capture_guard", Hooknum: nftables.ChainHookForward, Priority: nftables.ChainPriorityMangle, Type: nftables.ChainTypeFilter})
		add(guard, meta(expr.MetaKeyOIFNAME, nftablesIfname(r.tunOptions.Name), false), bypass)
		// Let already-established direct TCP flows finish even after short
		// @dns4_direct DNS TTLs expire; new TCP SYNs and UDP stay fail-closed.
		establishedTCP := append(proto(unix.IPPROTO_TCP),
			&expr.Ct{Register: 1, Key: expr.CtKeySTATE},
			&expr.Bitwise{
				SourceRegister: 1,
				DestRegister:   1,
				Len:            4,
				Mask:           binaryutil.NativeEndian.PutUint32(expr.CtStateBitESTABLISHED),
				Xor:            binaryutil.NativeEndian.PutUint32(0),
			},
			&expr.Cmp{
				Op:       expr.CmpOpNeq,
				Register: 1,
				Data:     binaryutil.NativeEndian.PutUint32(0),
			},
		)
		add(guard, establishedTCP, bypass)
		r.captureExclusions(nft, table, guard)
		add(guard, nil, &expr.Verdict{Kind: expr.VerdictDrop})
	}
	dns := nft.AddChain(&nftables.Chain{Table: table, Name: "capture_dns", Hooknum: nftables.ChainHookPrerouting, Priority: nftables.ChainPriorityRef(*nftables.ChainPriorityNATDest - 1), Type: nftables.ChainTypeNAT})
	scoped := []*nftables.Chain{policy, dns}
	data := []*nftables.Chain{policy}
	var reject *nftables.Chain
	if len(p.UDPRejectOutsideDNSBypass) > 0 {
		reject = nft.AddChain(&nftables.Chain{Table: table, Name: "capture_udp_reject", Hooknum: nftables.ChainHookForward, Priority: nftables.ChainPriorityRef(*nftables.ChainPriorityMangle - 1), Type: nftables.ChainTypeFilter})
		add(reject, meta(expr.MetaKeyL4PROTO, []byte{unix.IPPROTO_UDP}, true), bypass)
		scoped = append(scoped, reject)
		data = append(data, reject)
	}
	for _, c := range scoped {
		// Ingress ownership is independent of source prefixes: routed or
		// overlapping LAN addresses arriving through an overlay are not LAN input.
		if len(p.SourceInterfaces) > 0 {
			var outsideLAN []expr.Any
			for _, name := range p.SourceInterfaces {
				outsideLAN = append(outsideLAN, meta(expr.MetaKeyIIFNAME, nftablesIfname(name), true)...)
			}
			add(c, outsideLAN, bypass)
		}
		// Forward sees the marks written by prerouting, including bypass-mark on
		// ordinary captured UDP. Only ingress classification may trust that mark.
		if c == reject {
			continue
		}
		add(c, meta(expr.MetaKeyMARK, binaryutil.NativeEndian.PutUint32(p.BypassMark), false), bypass)
		gids := p.BypassGIDs
		if c == dns {
			gids = p.DNSBypassGIDs
		}
		for _, gid := range gids {
			add(c, meta(expr.MetaKeySKGID, binaryutil.NativeEndian.PutUint32(gid), false), bypass)
		}
		add(c, meta(expr.MetaKeyIIFNAME, nftablesIfname(r.tunOptions.Name), false), bypass)
	}
	prefixExpr := func(prefix netip.Prefix, source, invert bool) []expr.Any {
		family, offset, length := byte(nftables.TableFamilyIPv4), uint32(16), uint32(4)
		if !prefix.Addr().Is4() {
			family, offset, length = byte(nftables.TableFamilyIPv6), 24, 16
		}
		if source {
			if length == 4 {
				offset = 12
			} else {
				offset = 8
			}
		}
		mask := make([]byte, length)
		for bit := 0; bit < prefix.Bits(); bit++ {
			mask[bit/8] |= 1 << (7 - bit%8)
		}
		op := expr.CmpOpEq
		if invert {
			op = expr.CmpOpNeq
		}
		result := meta(expr.MetaKeyNFPROTO, []byte{family}, false)
		return append(result, &expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: offset, Len: length},
			&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: length, Mask: mask, Xor: make([]byte, length)},
			&expr.Cmp{Op: op, Register: 1, Data: prefix.Addr().AsSlice()})
	}
	for _, prefix := range append(append([]netip.Prefix{}, p.Sources...), p.DNS6Sources...) {
		for _, protocol := range []byte{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
			matches := append(prefixExpr(prefix, true, false), proto(protocol)...)
			matches = append(matches, port(53)...)
			add(dns, matches, &expr.Immediate{Register: 1, Data: binaryutil.BigEndian.PutUint16(p.DNSPort)}, &expr.Redir{RegisterProtoMin: 1, Flags: unix.NF_NAT_RANGE_PROTO_SPECIFIED})
		}
	}

	var staticExcludeSet *nftables.Set
	if len(r.tunOptions.Inet4RouteExcludeAddress) > 0 {
		var err error
		staticExcludeSet, err = addStaticExcludeIPv4Set(nft, table, r.tunOptions.Inet4RouteExcludeAddress)
		if err != nil {
			return err
		}
	}

	var outsideSources []expr.Any
	for _, prefix := range p.Sources {
		outsideSources = append(outsideSources, prefixExpr(prefix, true, true)...)
	}
	for _, c := range data {
		add(c, meta(expr.MetaKeyNFPROTO, []byte{byte(nftables.TableFamilyIPv4)}, true), bypass)
		add(c, outsideSources, bypass)
		if staticExcludeSet != nil {
			add(c, nftablesCreateDestinationIPSetExprs(staticExcludeSet.ID, staticExcludeSet.Name, nftables.TableFamilyIPv4, false), bypass)
		}
		for _, dest := range p.UDPBypassDestinations {
			matches := append(proto(unix.IPPROTO_UDP), prefixExpr(dest.Prefix, false, false)...)
			if dest.Port != 0 {
				matches = append(matches, port(dest.Port)...)
			}
			add(c, matches, bypass)
		}
	}
	for _, protocol := range []byte{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
		add(policy, append(proto(protocol), port(53)...), bypass)
	}
	for _, n := range p.UDPBypass {
		add(policy, append(proto(unix.IPPROTO_UDP), port(n)...), bypass)
	}
	// Reuse the provider-backed set, including live updates. This must run
	// before UDP conntrack marks are restored, not only in the NAT chain.
	// Fake addresses still need Mihomo even if a provider includes them.
	if len(*r.routeExcludeAddressSet) > 0 {
		var matches []expr.Any
		if p.FakeIP.IsValid() {
			matches = prefixExpr(p.FakeIP, false, true)
		}
		matches = append(matches, nftablesCreateDestinationIPSetExprs(3, "inet4_route_exclude_address_set", nftables.TableFamilyIPv4, false)...)
		add(policy, matches, bypass)
	}
	// Only TCP/UDP can reach the transport-port expression below.
	transport := nft.AddChain(&nftables.Chain{Table: table, Name: "capture_ports"})
	for _, protocol := range []byte{unix.IPPROTO_TCP, unix.IPPROTO_UDP} {
		add(policy, proto(protocol), &expr.Verdict{Kind: expr.VerdictGoto, Chain: transport.Name})
	}
	add(policy, nil, bypass)
	if p.FakeIP.IsValid() {
		add(transport, prefixExpr(p.FakeIP, false, false), &expr.Verdict{Kind: expr.VerdictReturn})
	}
	if p.DNSBypassDomainSet != "" || p.DNSBypassRules {
		for _, entry := range []struct {
			name    string
			verdict expr.VerdictKind
		}{{dnsDirectSet, expr.VerdictAccept}, {dnsCaptureSet, expr.VerdictReturn}} {
			set := captureDNSSet(table, entry.name)
			if err := nft.AddSet(set, nil); err != nil {
				return err
			}
			matches := nftablesCreateDestinationIPSetExprs(set.ID, set.Name, nftables.TableFamilyIPv4, false)
			add(transport, matches, &expr.Verdict{Kind: entry.verdict})
			if entry.name == dnsDirectSet && reject != nil {
				for _, n := range p.UDPRejectOutsideDNSBypass {
					outside := nftablesCreateDestinationIPSetExprs(set.ID, set.Name, nftables.TableFamilyIPv4, true)
					add(reject, append(port(n), outside...), &expr.Reject{Type: unix.NFT_REJECT_ICMP_UNREACH, Code: 3}) // ICMPv4 port unreachable
				}
			}
		}
	}
	for _, n := range p.Ports {
		add(transport, port(n), &expr.Verdict{Kind: expr.VerdictReturn})
	}
	add(transport, nil, bypass)
	return nil
}

// addStaticExcludeIPv4Set registers the static exclude interval set in the
// caller's nftables batch without calling Flush mid-transaction.
func addStaticExcludeIPv4Set(nft *nftables.Conn, table *nftables.Table, prefixes []netip.Prefix) (*nftables.Set, error) {
	var builder netipx.IPSetBuilder
	for _, prefix := range prefixes {
		if prefix.Addr().Is4() {
			builder.AddPrefix(prefix)
		}
	}
	ipSet, err := builder.IPSet()
	if err != nil {
		return nil, err
	}
	ranges := ipSet.Ranges()
	if len(ranges) == 0 {
		return nil, nil
	}
	elements := make([]nftables.SetElement, 0, len(ranges)*2)
	for _, rr := range ranges {
		elements = append(elements, nftables.SetElement{Key: rr.From().AsSlice()})
		if endAddr := rr.To().Next(); endAddr.IsValid() {
			elements = append(elements, nftables.SetElement{
				Key:         endAddr.AsSlice(),
				IntervalEnd: true,
			})
		}
	}
	set := &nftables.Set{
		Table:    table,
		ID:       9,
		Name:     "inet4_route_exclude_static_set",
		Interval: true,
		KeyType:  nftables.TypeIPAddr,
	}
	if err := nft.AddSet(set, elements); err != nil {
		return nil, err
	}
	return set, nil
}
