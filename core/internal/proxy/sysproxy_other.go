//go:build !windows

package proxy

// refreshWinINet is Windows-only; macOS networksetup takes effect
// without an equivalent notification call.
func refreshWinINet() error { return nil }
