package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

const (
	// maxBody is the largest upstream answer the tool reads. The real
	// answers are under 1 MiB.
	maxBody = 4 << 20

	githubAPIHost = "api.github.com"
)

// fetcher reads upstream answers. It only sends GET requests over https,
// follows a redirect only to the same host and port, and sends the GitHub
// token only to api.github.com.
type fetcher struct {
	client *http.Client
	token  string
}

func newFetcher(transport http.RoundTripper, token string) *fetcher {
	client := &http.Client{
		Transport: transport,
		Timeout:   30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "https" || req.URL.Host != via[0].URL.Host {
				return fmt.Errorf("redirect to another host: %s", req.URL.Redacted())
			}
			return nil
		},
	}
	return &fetcher{client: client, token: token}
}

func (f *fetcher) get(rawURL string) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("not https: %s", rawURL)
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	if u.Host == githubAPIHost {
		req.Header.Set("Accept", "application/vnd.github+json")
		if f.token != "" {
			req.Header.Set("Authorization", "Bearer "+f.token)
		}
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, httpStatusError{code: resp.StatusCode, url: rawURL}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxBody {
		return nil, fmt.Errorf("GET %s: answer is larger than %d bytes", rawURL, maxBody)
	}
	return body, nil
}

// httpStatusError is an answer with a status other than 200 OK.
type httpStatusError struct {
	code int
	url  string
}

func (e httpStatusError) Error() string {
	return fmt.Sprintf("GET %s: %d %s", e.url, e.code, http.StatusText(e.code))
}
