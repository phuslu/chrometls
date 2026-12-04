.PHONY: all lib cross embed zig-lib zig-all zig-linux-amd64 zig-linux-arm64 zig-darwin-amd64 zig-darwin-arm64 test clean

all: lib

# Build for current host (auto-uses `zig cc/c++` if zig is installed, otherwise system cc/c++).
lib:
	python3 native/build.py

# Cross-compile all 4 platforms via `zig cc/c++` into build/<os>_<arch>/.
cross:
	python3 native/build.py --platform all

# Refresh the per-platform libraries embedded by internal/bssl.
embed: cross
	mkdir -p internal/bssl/assets
	gzip -n -9 -c build/linux_amd64/libchrometls.so > internal/bssl/assets/libchrometls_linux_amd64.gz
	gzip -n -9 -c build/linux_arm64/libchrometls.so > internal/bssl/assets/libchrometls_linux_arm64.gz
	gzip -n -9 -c build/darwin_amd64/libchrometls.dylib > internal/bssl/assets/libchrometls_darwin_amd64.gz
	gzip -n -9 -c build/darwin_arm64/libchrometls.dylib > internal/bssl/assets/libchrometls_darwin_arm64.gz

# Pure Zig build (requires zig on PATH).
zig-lib:
	zig build -Doptimize=ReleaseFast $(ZIG_FLAGS)

# Cross-compile all 4 platforms via `build.zig` into zig-out/lib/<os>_<arch>/.
zig-all:
	zig build all -Doptimize=ReleaseFast $(ZIG_FLAGS)

zig-linux-amd64:
	zig build linux_amd64 -Doptimize=ReleaseFast $(ZIG_FLAGS)

zig-linux-arm64:
	zig build linux_arm64 -Doptimize=ReleaseFast $(ZIG_FLAGS)

zig-darwin-amd64:
	zig build darwin_amd64 -Doptimize=ReleaseFast $(ZIG_FLAGS)

zig-darwin-arm64:
	zig build darwin_arm64 -Doptimize=ReleaseFast $(ZIG_FLAGS)

test: lib
	CGO_ENABLED=0 CHROMETLS_LIB_PATH=$(CURDIR)/build/libchrometls.so go test -v -race=false ./...

clean:
	rm -rf build zig-out .zig-cache
