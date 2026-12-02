VERSION := $(shell cat VERSION)
BINDIR := bin
CMDS := rdkflowd rdkipfixd rdksnmpd rdkpcapd

.PHONY: all build clean test fmt vet

all: build

build:
	@mkdir -p $(BINDIR)
	@for c in $(CMDS); do \
		echo "building $$c..."; \
		CGO_ENABLED=1 go build -o $(BINDIR)/$$c ./cmd/$$c; \
	done

clean:
	rm -rf $(BINDIR)

fmt:
	go fmt ./...

vet:
	go vet ./...

test:
	go test ./...
