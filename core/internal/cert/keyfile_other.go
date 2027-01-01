//go:build !windows

package cert

// hardenKeyFile tightens the CA private key to 0600 and verifies no
// group/other bits remain (covers keys created by older builds or
// copied in with looser modes).
func hardenKeyFile(path string) error {
	return hardenKeyFileMode(path)
}
