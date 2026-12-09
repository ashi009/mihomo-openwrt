package jls

import (
	"context"
	"errors"
	"net"
)

const Mode = "jls"

var errDisabled = errors.New("JLS is disabled in this build")

type User struct {
	Username string
	Password string
}

type Config struct{}

type ClientConfig struct {
	Config
	ServerName        string
	ALPN              []string
	ClientFingerprint string
}

type ServerConfig struct{}

func NewConfig(string, string) (*Config, error) {
	return nil, errDisabled
}

func NewClientConfig(string, string, string, []string) (*ClientConfig, error) {
	return nil, errDisabled
}

func NewClient(context.Context, net.Conn, *ClientConfig) (net.Conn, error) {
	return nil, errDisabled
}

func NewServerConfig(string, string, []User, []string, uint64, func(context.Context, string, string) (net.Conn, error)) (*ServerConfig, error) {
	return nil, errDisabled
}

func Server(context.Context, net.Conn, *ServerConfig) (net.Conn, error) {
	return nil, errDisabled
}

func UserFromConn(net.Conn) (string, bool) {
	return "", false
}
