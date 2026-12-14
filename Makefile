VERSION ?= 0.0.0-dev
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null)

PKG     := github.com/plumarius/fenice
LDFLAGS := -X $(PKG)/internal/version.Version=$(VERSION) -X $(PKG)/internal/version.Commit=$(COMMIT)
GOBUILD := go build -trimpath -ldflags '$(LDFLAGS)'

# Decision 5 in PLAN.md: no cgo, for the builds and for every check.
export CGO_ENABLED := 0

.PHONY: cli agent check

cli:
	GOOS=darwin GOARCH=arm64 $(GOBUILD) -o bin/fenice-darwin-arm64 ./cmd/fenice
	GOOS=linux GOARCH=amd64 $(GOBUILD) -o bin/fenice-linux-amd64 ./cmd/fenice

agent:
	GOOS=linux GOARCH=amd64 $(GOBUILD) -o bin/feniced-linux-amd64 ./cmd/feniced

check:
	GOOS=linux GOARCH=amd64 go build ./...
	GOOS=darwin GOARCH=arm64 go build -o /dev/null ./cmd/fenice
	GOOS=linux GOARCH=amd64 go vet ./...
	go vet ./...
	go test ./...
