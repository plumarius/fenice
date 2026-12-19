package main

import (
	"net/http"
	"strings"
	"testing"
)

func TestFetchReadsBody(t *testing.T) {
	u := newUpstream(t)
	u.text("https://cdn.kernel.org/pub/", "listing")
	body, err := newFetcher(u.transport(), "").get("https://cdn.kernel.org/pub/")
	if err != nil || string(body) != "listing" {
		t.Fatalf("get = %q, %v; want %q, nil", body, err, "listing")
	}
}

func TestFetchRefusesPlainHTTP(t *testing.T) {
	u := newUpstream(t)
	if _, err := newFetcher(u.transport(), "").get("http://cdn.kernel.org/pub/"); err == nil {
		t.Fatal("get of an http URL succeeded, want an error")
	}
	if n := len(u.requests("cdn.kernel.org")); n != 0 {
		t.Fatalf("%d requests reached the server, want 0", n)
	}
}

func TestFetchRefusesStatusNotOK(t *testing.T) {
	u := newUpstream(t)
	if _, err := newFetcher(u.transport(), "").get("https://cdn.kernel.org/missing"); err == nil {
		t.Fatal("get of a 404 succeeded, want an error")
	}
}

func TestFetchRefusesBodyOverLimit(t *testing.T) {
	u := newUpstream(t)
	u.text("https://cdn.kernel.org/exact", strings.Repeat("x", maxBody))
	u.text("https://cdn.kernel.org/big", strings.Repeat("x", maxBody+1))
	f := newFetcher(u.transport(), "")
	if _, err := f.get("https://cdn.kernel.org/exact"); err != nil {
		t.Fatalf("body of exactly %d bytes: %v, want no error", maxBody, err)
	}
	if _, err := f.get("https://cdn.kernel.org/big"); err == nil {
		t.Fatalf("body of %d bytes succeeded, want an error", maxBody+1)
	}
}

func TestFetchFollowsRedirectOnSameHost(t *testing.T) {
	u := newUpstream(t)
	u.handle("https://api.github.com/old", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://api.github.com/new", http.StatusFound)
	})
	u.text("https://api.github.com/new", "moved")
	body, err := newFetcher(u.transport(), "").get("https://api.github.com/old")
	if err != nil || string(body) != "moved" {
		t.Fatalf("get = %q, %v; want %q, nil", body, err, "moved")
	}
}

func TestFetchRefusesRedirectElsewhere(t *testing.T) {
	for _, target := range []string{
		"https://evil.example/steal",
		"https://api.github.com:8443/steal",
		"http://api.github.com/steal",
	} {
		t.Run(target, func(t *testing.T) {
			u := newUpstream(t)
			u.handle("https://api.github.com/start", func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, target, http.StatusFound)
			})
			u.text(target, "stolen")
			if _, err := newFetcher(u.transport(), "secret-token").get("https://api.github.com/start"); err == nil {
				t.Fatalf("redirect to %s was followed, want an error", target)
			}
			for _, r := range u.seen {
				if strings.Contains(r.URL.Path, "steal") {
					t.Fatalf("a request reached %s%s", r.Host, r.URL.Path)
				}
			}
		})
	}
}

func TestFetchSendsTokenOnlyToGitHubAPI(t *testing.T) {
	u := newUpstream(t)
	u.text("https://api.github.com/repos/x", "{}")
	u.text("https://cdn.kernel.org/pub/", "listing")
	f := newFetcher(u.transport(), "secret-token")
	for _, url := range []string{"https://api.github.com/repos/x", "https://cdn.kernel.org/pub/"} {
		if _, err := f.get(url); err != nil {
			t.Fatal(err)
		}
	}
	if got := u.requests("api.github.com")[0].Header.Get("Authorization"); got != "Bearer secret-token" {
		t.Errorf("api.github.com got Authorization %q, want the token", got)
	}
	if got := u.requests("cdn.kernel.org")[0].Header.Get("Authorization"); got != "" {
		t.Errorf("cdn.kernel.org got Authorization %q, want none", got)
	}
}

// TestRealTransportIgnoresProxyVariables: HTTPS_PROXY must not decide
// where the tool connects.
func TestRealTransportIgnoresProxyVariables(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
	req, _ := http.NewRequest("GET", "https://api.github.com/", nil)
	tr := upstreamTransport().(*http.Transport)
	if tr.Proxy != nil {
		if u, _ := tr.Proxy(req); u != nil {
			t.Fatalf("requests go through proxy %s", u)
		}
	}
}
