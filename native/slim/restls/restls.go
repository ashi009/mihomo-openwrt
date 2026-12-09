package restls

import (
	"context"
	"errors"
	"net"
)

const Mode = "restls"

var errDisabled = errors.New("Restls is disabled in this build")

// The shared TLS wrapper clones and decorates the config before dialing.
// No constructor in this profile supplies a Restls config.
type Config struct {
	ServerName         string
	NextProtos         []string
	InsecureSkipVerify bool
	ForceTLS12         bool
}

func (c *Config) Clone() *Config {
	clone := *c
	return &clone
}

type ServerConfig struct {
	ServerHostname string
	Password       string
	RestlsScript   string
	MinRecordLen   int
	RateLimit      uint64
	DialContext    func(context.Context, string, string) (net.Conn, error)
}

func NewRestlsConfig(string, string, string, string, string) (*Config, error) {
	return nil, errDisabled
}

func NewRestls(context.Context, net.Conn, *Config) (net.Conn, error) {
	return nil, errDisabled
}

func SetFingerprint(*Config, string, string) error {
	return errDisabled
}

func SetNameCertVerify(*Config, string) {}

func Server(context.Context, net.Conn, *ServerConfig) (net.Conn, error) {
	return nil, errDisabled
}
