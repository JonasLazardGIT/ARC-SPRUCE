.PHONY: portable native docker check results clean

GO ?= go
BIN_DIR := bin
PORTABLE_BIN := $(BIN_DIR)/spruce
NATIVE_BIN := $(BIN_DIR)/spruce-native
IMAGE ?= spruce:portable

portable:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 $(GO) build -trimpath -o $(PORTABLE_BIN) ./cmd/spruce

native:
	@if [ "$$(go env GOOS)" != darwin ] || [ "$$(go env GOARCH)" != arm64 ]; then \
		echo "native build requires darwin/arm64" >&2; exit 1; \
	fi
	@if [ "$$(go env CGO_ENABLED)" != 1 ]; then \
		echo "native build requires Cgo (set up an Apple clang toolchain)" >&2; exit 1; \
	fi
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=1 $(GO) build -trimpath -tags spruce_arm64_native -o $(NATIVE_BIN) ./cmd/spruce

docker:
	@metadata="$$(CGO_ENABLED=0 $(GO) run ./cmd/spruce --version --format json)"; \
	commit="$$(printf '%s\n' "$$metadata" | sed -n 's/.*"release_commit":"\([0-9a-f]*\)".*/\1/p')"; \
	digest="$$(printf '%s\n' "$$metadata" | sed -n 's/.*"source_digest":"\([0-9a-f]*\)".*/\1/p')"; \
	dirty="$$(printf '%s\n' "$$metadata" | sed -n 's/.*"dirty":\([^,}]*\).*/\1/p')"; \
	test -n "$$commit" -a -n "$$digest" -a -n "$$dirty"; \
	docker build --build-arg VCS_REF="$$commit" --build-arg SOURCE_DIGEST="$$digest" \
		--build-arg GIT_MODIFIED="$$dirty" --tag $(IMAGE) .

results: portable
	$(PORTABLE_BIN) results validate --repository . --write

check:
	@files="$$(git ls-files -co --exclude-standard -- '*.go' | while IFS= read -r file; do [ ! -f "$$file" ] || printf '%s\n' "$$file"; done)"; \
		test -z "$$(gofmt -l $$files)"
	git diff --check
	CGO_ENABLED=0 $(GO) test ./...
	$(GO) vet ./...
	$(GO) run ./cmd/spruce results validate --repository .

clean:
	@rm -f $(PORTABLE_BIN) $(NATIVE_BIN)
