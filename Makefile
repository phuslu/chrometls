.PHONY: all lib cross zig-lib zig-all zig-linux-amd64 zig-linux-arm64 zig-darwin-amd64 zig-darwin-arm64 test clean

all: lib

# Build for current host (auto-uses `zig cc/c++` if zig is installed, otherwise system cc/c++).
lib:
	python3 native/build.py

# Cross-compile all 4 platforms via `zig cc/c++` into build/<os>_<arch>/.
cross:
	python3 native/build.py --platform all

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
	CGO_ENABLED=0 NAIVECONN_LIB_PATH=$(CURDIR)/build/libchrometls.so go test -v -race=false ./...

clean:
	rm -rf build zig-out .zig-cache
