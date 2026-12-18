//go:build !linux

package tailnet

import (
	"context"
	"errors"
)

func Normalize(c Config) (Config, error) {
	if !c.Enable {
		return Config{}, nil
	}
	return c, errors.New("tailnet requires Linux")
}

func Apply(c Config) error {
	if !c.Enable {
		return nil
	}
	return errors.New("tailnet requires Linux")
}

func Shutdown() {}

func CertPair(context.Context, string) ([]byte, []byte, error) {
	return nil, nil, errors.New("tailnet requires Linux")
}
