# bb5-tools UID launcher bridge Makefile
# SPDX-License-Identifier: GPL-2.0-only

PYTHON ?= python3
ARM_CC ?= clang
ARM_CXX ?= clang++
LLD ?= ld.lld
TARGET_TRIPLE ?= armv6kz-none-eabi
ARCH_FLAGS ?= -march=armv6kz

BUILD_DIR := build
OBJ_DIR := $(BUILD_DIR)/obj
ELF := $(BUILD_DIR)/bb5uidlaunch.elf
EXE := $(BUILD_DIR)/bb5uidlaunch.exe
SISX := $(BUILD_DIR)/bb5uidlaunch.sisx
E32_BUILDER := ../../tools/symbian/e32.py
SISX_BUILDER := ../../tools/symbian/sisx.py
SISX_MANIFEST := package.json

.PHONY: all exe sisx clean

all: $(SISX)
exe: $(EXE)
sisx: $(SISX)

$(OBJ_DIR):
	mkdir -p "$(OBJ_DIR)"

$(OBJ_DIR)/startup.o: src/startup.S | $(OBJ_DIR)
	$(ARM_CC) -target $(TARGET_TRIPLE) $(ARCH_FLAGS) -c "$<" -o "$@"

$(OBJ_DIR)/bb5uidlaunch.o: src/bb5uidlaunch.cpp src/symbian_defs.h | $(OBJ_DIR)
	$(ARM_CXX) -target $(TARGET_TRIPLE) $(ARCH_FLAGS) -nostdlib -fPIC -fno-rtti -fno-exceptions -I src -c "$<" -o "$@"

$(ELF): $(OBJ_DIR)/startup.o $(OBJ_DIR)/bb5uidlaunch.o src/app.lds
	$(LLD) -T src/app.lds -e _E32Startup -z max-page-size=4 -shared -Bsymbolic --unresolved-symbols=ignore-all $(OBJ_DIR)/startup.o $(OBJ_DIR)/bb5uidlaunch.o -o "$@"

$(EXE): $(ELF) $(E32_BUILDER)
	$(PYTHON) "$(E32_BUILDER)" "$<" "$@" --uid3 0xE0000BB6

$(SISX): $(EXE) $(SISX_BUILDER) $(SISX_MANIFEST)
	$(PYTHON) "$(SISX_BUILDER)" --manifest "$(SISX_MANIFEST)" --root . --output "$@"

clean:
	rm -rf "$(BUILD_DIR)"
