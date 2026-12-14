VERSION ?= 0.0.0-dev
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null)

PKG     := github.com/plumarius/fenice
LDFLAGS := -X $(PKG)/internal/version.Version=$(VERSION) -X $(PKG)/internal/version.Commit=$(COMMIT)
GOBUILD := CGO_ENABLED=0 go build -trimpath -ldflags '$(LDFLAGS)'

.PHONY: cli agent check

cli:
	GOOS=darwin GOARCH=arm64 $(GOBUILD) -o bin/fenice-darwin-arm64 ./cmd/fenice
	GOOS=linux GOARCH=amd64 $(GOBUILD) -o bin/fenice-linux-amd64 ./cmd/fenice

agent:
	GOOS=linux GOARCH=amd64 $(GOBUILD) -o bin/feniced-linux-amd64 ./cmd/feniced

check:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./...
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -o /dev/null ./cmd/fenice
	GOOS=linux GOARCH=amd64 go vet ./...
	go vet ./...
	go test ./...
