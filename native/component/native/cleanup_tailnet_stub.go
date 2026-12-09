//go:build !linux || no_tailnet

package native

func cleanupTailnet(bool, string, func(error)) {}
