package tproxy

import "errors"

var errDisabled = errors.New("tproxy iptables is disabled in this build")

func SetTProxyIPTables(string, []string, uint16, bool, uint16) error {
	return errDisabled
}

func CleanupTProxyIPTables() {}
