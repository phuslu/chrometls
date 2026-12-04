ROOT_DIR := $(abspath $(CURDIR)/..)
NATIVE_DIR := $(CURDIR)
BSSL_DIR := $(ROOT_DIR)/internal/bssl
LIB_DIR := $(BSSL_DIR)/lib
OBJ_DIR := $(NATIVE_DIR)/.build
ASSETS_DIR := $(BSSL_DIR)
PYTHON ?= python3

.PHONY: all lib cross embed zig-lib zig-all zig-linux-amd64 zig-linux-arm64 zig-linux-arm zig-darwin-amd64 zig-darwin-arm64 zig-windows-amd64 zig-windows-arm64 test clean

all: lib

# Build for current host (auto-uses `zig cc/c++` if zig is installed, otherwise system cc/c++).
lib:
	$(PYTHON) $(NATIVE_DIR)/build.py --build-dir $(LIB_DIR) --obj-dir $(OBJ_DIR)

# Cross-compile all supported platforms via `zig cc/c++` into lib/<os>_<arch>/.
cross:
	$(PYTHON) $(NATIVE_DIR)/build.py --platform all --build-dir $(LIB_DIR) --obj-dir $(OBJ_DIR)

# Refresh the per-platform libraries embedded by internal/bssl.
embed: cross
	mkdir -p $(ASSETS_DIR)
	cp $(LIB_DIR)/linux_amd64/libchrometls.so $(ASSETS_DIR)/libchrometls_linux_amd64.so
	cp $(LIB_DIR)/linux_arm64/libchrometls.so $(ASSETS_DIR)/libchrometls_linux_arm64.so
	cp $(LIB_DIR)/linux_arm/libchrometls.so $(ASSETS_DIR)/libchrometls_linux_arm.so
	cp $(LIB_DIR)/darwin_amd64/libchrometls.dylib $(ASSETS_DIR)/libchrometls_darwin_amd64.dylib
	cp $(LIB_DIR)/darwin_arm64/libchrometls.dylib $(ASSETS_DIR)/libchrometls_darwin_arm64.dylib
	cp $(LIB_DIR)/windows_amd64/chrometls.dll $(ASSETS_DIR)/libchrometls_windows_amd64.dll
	cp $(LIB_DIR)/windows_arm64/chrometls.dll $(ASSETS_DIR)/libchrometls_windows_arm64.dll

# Pure Zig build (requires zig on PATH).
zig-lib:
	cd $(NATIVE_DIR) && zig build -Doptimize=ReleaseFast -p $(BSSL_DIR) $(ZIG_FLAGS)

# Cross-compile all supported platforms via `build.zig` into lib/<os>_<arch>/.
zig-all:
	cd $(NATIVE_DIR) && zig build all -Doptimize=ReleaseFast -p $(BSSL_DIR) $(ZIG_FLAGS)

zig-linux-amd64:
	cd $(NATIVE_DIR) && zig build linux_amd64 -Doptimize=ReleaseFast -p $(BSSL_DIR) $(ZIG_FLAGS)

zig-linux-arm64:
	cd $(NATIVE_DIR) && zig build linux_arm64 -Doptimize=ReleaseFast -p $(BSSL_DIR) $(ZIG_FLAGS)

zig-linux-arm:
	cd $(NATIVE_DIR) && zig build linux_arm -Doptimize=ReleaseFast -p $(BSSL_DIR) $(ZIG_FLAGS)

zig-darwin-amd64:
	cd $(NATIVE_DIR) && zig build darwin_amd64 -Doptimize=ReleaseFast -p $(BSSL_DIR) $(ZIG_FLAGS)

zig-darwin-arm64:
	cd $(NATIVE_DIR) && zig build darwin_arm64 -Doptimize=ReleaseFast -p $(BSSL_DIR) $(ZIG_FLAGS)

zig-windows-amd64:
	cd $(NATIVE_DIR) && zig build windows_amd64 -Doptimize=ReleaseFast -p $(BSSL_DIR) $(ZIG_FLAGS)

zig-windows-arm64:
	cd $(NATIVE_DIR) && zig build windows_arm64 -Doptimize=ReleaseFast -p $(BSSL_DIR) $(ZIG_FLAGS)

test: lib
	cd $(ROOT_DIR) && CGO_ENABLED=0 CHROMETLS_LIB_PATH=$(LIB_DIR)/libchrometls.so go test -v -race=false ./...

clean:
	rm -rf $(LIB_DIR) $(OBJ_DIR) $(NATIVE_DIR)/.zig-cache $(ROOT_DIR)/.zig-cache $(ROOT_DIR)/zig-out
