.PHONY: all lib zig-lib test clean

all: lib

# Auto-uses `zig cc/c++` if zig is installed, otherwise falls back to system cc/c++.
lib:
	python3 native/build.py

# Pure Zig build (requires zig on PATH; pass ZIG_FLAGS="-Dtarget=x86_64-linux-gnu.2.17" to cross-compile).
zig-lib:
	zig build -Doptimize=ReleaseFast $(ZIG_FLAGS)

test: lib
	CGO_ENABLED=0 NAIVECONN_LIB_PATH=$(CURDIR)/build/libchrometls.so go test -v -race=false ./...

clean:
	rm -rf build zig-out .zig-cache
