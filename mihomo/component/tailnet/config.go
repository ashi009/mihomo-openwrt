package tailnet

import "net/netip"

// Config configures the embedded Tailscale service and its DNS integration.
type Config struct {
	// Firewall backend for Tailscale dataplane rules ("nftables", "iptables", or "auto").
	FirewallMode string `yaml:"firewall-mode" json:"firewall-mode"`
	// Enables the embedded Tailscale node.
	Enable bool `yaml:"enable" json:"enable"`
	// Logical tailnet identifier referenced by tailscale://<name> DNS resolvers.
	Name string `yaml:"name" json:"name"`
	// Tailnet machine hostname; defaults to the system hostname when empty.
	Hostname string `yaml:"hostname" json:"hostname"`
	// TUN interface name created for the tailnet.
	Interface string `yaml:"interface" json:"interface"`
	// Directory under mihomo home storing tailscaled state and keys.
	StateDir string `yaml:"state-dir" json:"state-dir"`
	// Tailscale coordination server URL.
	ControlURL string `yaml:"control-url" json:"control-url"`
	// Optional path to a pre-authentication key file for headless enrollment.
	AuthKeyFile string `yaml:"auth-key-file" json:"auth-key-file"`
	// Explicit IPv4/IPv6 CIDR prefixes advertised as subnet routes.
	AdvertiseRoutes []netip.Prefix `yaml:"advertise-routes" json:"advertise-routes"`
	// LAN interfaces whose non-link-local prefixes are auto-discovered and advertised.
	AdvertiseInterfaces []string `yaml:"advertise-interfaces" json:"advertise-interfaces"`
	// Whether to accept subnet routes advertised by other tailnet peers.
	AcceptRoutes bool `yaml:"accept-routes" json:"accept-routes"`
	// WireGuard UDP listen port.
	Port uint16 `yaml:"port" json:"port"`
}
