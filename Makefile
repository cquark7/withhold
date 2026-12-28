.PHONY: build test race vet staticcheck fuzz-smoke fmt-check check verify clean

build:
	CGO_ENABLED=0 go build -trimpath -o bin/withhold ./cmd/withhold

test:
	go test ./...

race:
	go test -race ./...

vet:
	go vet ./...

staticcheck:
	GOTOOLCHAIN=$$(go env GOVERSION) go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...

fuzz-smoke:
	go test -run='^$$' -fuzz=FuzzParseContract -fuzztime=5s ./internal/contract
	go test -run='^$$' -fuzz=FuzzParseDotEnv -fuzztime=5s ./internal/migrate
	go test -run='^$$' -fuzz=FuzzDecodeVaultEnvelope -fuzztime=5s ./internal/secretstore/localvault
	go test -run='^$$' -fuzz=FuzzCleanAndUnsafePath -fuzztime=5s ./internal/broker
	go test -run='^$$' -fuzz=FuzzNormalizeAuthority -fuzztime=5s ./internal/broker
	go test -run='^$$' -fuzz=FuzzOverlapScrubReader -fuzztime=5s ./internal/broker
	go test -run='^$$' -fuzz=FuzzParseSigV4Authorization -fuzztime=5s ./internal/broker

fmt-check:
	@set -e; unformatted=$$(gofmt -l .); \
	if [ -n "$$unformatted" ]; then \
		printf 'Unformatted Go files:\n%s\n' "$$unformatted" >&2; \
		exit 1; \
	fi

check: fmt-check vet test build

verify: fmt-check vet race build

clean:
	rm -f bin/withhold
