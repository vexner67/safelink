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

.PHONY: bench load-check
bench:
	go test ./internal/cryptobox ./internal/app ./internal/storage -run '^$$' -bench . -benchmem -count 3
load-check: build
	mkdir -p work/optimization
	python3 scripts/load_check.py --output work/optimization/current-load.json
