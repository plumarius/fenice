// Package fixture holds code that the gosec rules in .golangci.yml must
// reject. It has its own go.mod, so ./... in the fenice module skips it.
package fixture

import (
	"crypto/tls"
	"net/http"
)

// Server has no ReadHeaderTimeout, so gosec G112 must report it.
func Server() *http.Server {
	return &http.Server{Addr: ":8080"}
}

// Client turns off certificate checks, so gosec G402 must report it.
func Client() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true}
}
