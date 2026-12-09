//go:build !linux || no_tailnet

package tailnet

import (
	"errors"
	"net/netip"
)

type Config struct {
	FirewallMode        string         `yaml:"firewall-mode" json:"firewall-mode"`
	Enable              bool           `yaml:"enable" json:"enable"`
	Name                string         `yaml:"name" json:"name"`
	Hostname            string         `yaml:"hostname" json:"hostname"`
	Interface           string         `yaml:"interface" json:"interface"`
	StateDir            string         `yaml:"state-dir" json:"state-dir"`
	ControlURL          string         `yaml:"control-url" json:"control-url"`
	AuthKeyFile         string         `yaml:"auth-key-file" json:"auth-key-file"`
	AdvertiseRoutes     []netip.Prefix `yaml:"advertise-routes" json:"advertise-routes"`
	AdvertiseInterfaces []string       `yaml:"advertise-interfaces" json:"advertise-interfaces"`
	AcceptRoutes        bool           `yaml:"accept-routes" json:"accept-routes"`
	Port                uint16         `yaml:"port" json:"port"`
}

func Normalize(c Config) (Config, error) {
	if c.Enable {
		return c, errors.New("tailnet support is omitted in this build")
	}
	return Config{}, nil
}

func Apply(c Config) error {
	if c.Enable {
		return errors.New("tailnet support is omitted in this build")
	}
	return nil
}

func Shutdown() {}
