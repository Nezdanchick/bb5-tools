# bb5-tools — Universal Nokia BB5 Diagnostic, Safe Flasher & Symbian Build Tools
# SPDX-License-Identifier: GPL-2.0-only

PREFIX  ?= /usr/local
DESTDIR ?=
BUILD_DIR ?= build

.PHONY: all clean install helper

all:
	cmake -S . -B "$(BUILD_DIR)" -DCMAKE_INSTALL_PREFIX="$(PREFIX)"
	cmake --build "$(BUILD_DIR)"

helper:
	cmake -S . -B "$(BUILD_DIR)" -DCMAKE_INSTALL_PREFIX="$(PREFIX)"
	cmake --build "$(BUILD_DIR)" --target helper

install:
	@test -f "$(BUILD_DIR)/cmake_install.cmake" || { \
		echo "Build first with 'make -C bb5-tools'." >&2; \
		exit 1; \
	}
	DESTDIR="$(DESTDIR)" cmake --install "$(BUILD_DIR)" --prefix "$(PREFIX)"

clean:
	rm -rf "$(BUILD_DIR)" device/helper/build
