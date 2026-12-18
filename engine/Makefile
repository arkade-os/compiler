# Cargo builds the native library itself (build.rs); these targets are for the WASI module and
# for checking other platforms by hand.
OUT ?= ../target/engine
TARGETS ?= darwin/arm64 darwin/amd64 linux/arm64 linux/amd64 linux/386

.PHONY: test wasm lib all vet clean

test:
	cargo test -p arkade-engine --features link

wasm:
	cd go && GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -trimpath -ldflags="-s -w" -o $(abspath $(OUT))/arkade.wasm ./wasm

# make lib TARGET=linux/arm64 CC="zig cc -target aarch64-linux-gnu"
lib:
	cd go && CGO_ENABLED=1 GOOS=$(word 1,$(subst /, ,$(TARGET))) GOARCH=$(word 2,$(subst /, ,$(TARGET))) \
		go build -buildmode=c-archive -trimpath -ldflags="-s -w" -o $(abspath $(OUT))/$(subst /,-,$(TARGET))/libarkade.a ./cabi

all: wasm
	@for target in $(TARGETS); do $(MAKE) --no-print-directory lib TARGET=$$target || exit 1; done

vet:
	cd go && go vet ./vm ./cabi && GOOS=wasip1 GOARCH=wasm go vet ./wasm

clean:
	rm -rf $(OUT)
