.PHONY: check test build
check:
	@test -z "$$(gofmt -l cmd internal)" || (gofmt -l cmd internal; exit 1)
	go vet ./...
	go test -race ./...
test:
	go test -race ./...
build:
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -o bin/safelink ./cmd/safelink
