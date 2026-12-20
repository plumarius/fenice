// Package fixture holds code that the gosec rules in .golangci.yml must
// reject. It has its own go.mod, so ./... in the fenice module skips it.
package fixture

import (
	"archive/zip"
	"crypto/tls"
	"net/http"
	"os"
	"path/filepath"
)

// Server has no ReadHeaderTimeout, so gosec G112 must report it.
func Server() *http.Server {
	return &http.Server{Addr: ":8080"}
}

// Client turns off certificate checks, so gosec G402 must report it.
func Client() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true}
}

// Serve has no timeouts at all, so gosec G114 must report it.
func Serve(h http.Handler) error {
	return http.ListenAndServe(":8080", h)
}

// Extract joins a name from the archive to dir without a check, so a name
// such as ../../etc/passwd escapes dir, and gosec G305 must report it.
func Extract(r *zip.Reader, dir string) error {
	for _, f := range r.File {
		out, err := os.Create(filepath.Join(dir, f.Name))
		if err != nil {
			return err
		}
		if err := out.Close(); err != nil {
			return err
		}
	}
	return nil
}
