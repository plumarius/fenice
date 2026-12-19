package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// upstream is a fake of every upstream host. It is one TLS server; the
// transport from transport() sends every connection to it, whatever host
// the URL names, so the tool's URLs keep their real host names.
type upstream struct {
	t      *testing.T
	server *httptest.Server
	mu     sync.Mutex
	routes map[string]http.HandlerFunc // key: host + path + "?" + query
	seen   []*http.Request
}

func newUpstream(t *testing.T) *upstream {
	u := &upstream{t: t, routes: map[string]http.HandlerFunc{}}
	u.server = httptest.NewTLSServer(http.HandlerFunc(u.serve))
	t.Cleanup(u.server.Close)
	return u
}

func (u *upstream) serve(w http.ResponseWriter, r *http.Request) {
	u.mu.Lock()
	u.seen = append(u.seen, r.Clone(context.Background()))
	h := u.routes[routeKey(r.Host, r.URL.Path, r.URL.RawQuery)]
	u.mu.Unlock()
	if h == nil {
		http.NotFound(w, r)
		return
	}
	h(w, r)
}

func routeKey(host, path, query string) string {
	if query != "" {
		return host + path + "?" + query
	}
	return host + path
}

// handle serves body at url, a full https URL.
func (u *upstream) handle(rawURL string, h http.HandlerFunc) {
	req, err := http.NewRequest("GET", rawURL, nil)
	if err != nil {
		u.t.Fatal(err)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.routes[routeKey(req.URL.Host, req.URL.Path, req.URL.RawQuery)] = h
}

func (u *upstream) text(rawURL, body string) {
	u.handle(rawURL, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(body)) })
}

// requests returns the requests the fake has seen for host.
func (u *upstream) requests(host string) []*http.Request {
	u.mu.Lock()
	defer u.mu.Unlock()
	var out []*http.Request
	for _, r := range u.seen {
		if r.Host == host {
			out = append(out, r)
		}
	}
	return out
}

func (u *upstream) transport() http.RoundTripper {
	tr := u.server.Client().Transport.(*http.Transport).Clone()
	addr := u.server.Listener.Addr().String()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	// The test certificate is for example.com; check it against that name
	// whatever host the URL names.
	tr.TLSClientConfig.ServerName = "example.com"
	return tr
}
