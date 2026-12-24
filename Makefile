VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

# Always run, so that version changes are picked up; go build does its own caching.
.PHONY: deposit-backend
deposit-backend:
	go build -ldflags "-X main.version=$(VERSION)" -o deposit-backend .

.PHONY: lint
lint:
	go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.14.0 run
	npx --yes @redocly/cli lint backend_oapi.json

.PHONY: test
test:
	go test ./...

.PHONY: test-verbose
test-verbose:
	go test -v ./...

cover.out: $(shell find . -name '*.go')
	go test -coverpkg=./... -coverprofile=cover.out ./...

.PHONY: cover
cover: cover.out
	go tool cover -html=cover.out

.PHONY: clean
clean:
	rm -f cover.out