VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
PKG     := github.com/juhanimerilehto/agentic-cyber-framework-lite
LDFLAGS := -s -w -buildid= -X $(PKG)/internal/version.Version=$(VERSION)
GOENV   := CGO_ENABLED=0 GOFLAGS=-mod=readonly

.PHONY: build test vet cross clean

build:
	$(GOENV) go build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o dist/artex-lite ./cmd/artex-lite

test:
	go test -race ./...

vet:
	go vet ./...

cross:
	$(GOENV) GOOS=windows GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o dist/artex-lite-windows-amd64.exe ./cmd/artex-lite
	$(GOENV) GOOS=linux   GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o dist/artex-lite-linux-amd64 ./cmd/artex-lite
	$(GOENV) GOOS=linux   GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o dist/artex-lite-linux-arm64 ./cmd/artex-lite
	$(GOENV) GOOS=darwin  GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o dist/artex-lite-darwin-amd64 ./cmd/artex-lite
	$(GOENV) GOOS=darwin  GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o dist/artex-lite-darwin-arm64 ./cmd/artex-lite

clean:
	rm -rf dist
