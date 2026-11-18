# bb5-tools — Universal Nokia BB5 Diagnostic, Safe Flasher & Early Logger Makefile
# SPDX-License-Identifier: GPL-2.0-only

CC      ?= gcc
CFLAGS  ?= -Wall -Wextra -O2 -std=gnu11 -Iinclude
DEPFLAGS = -MMD -MP
LDFLAGS ?= -lusb-1.0 -lpthread
PYTHON  ?= python3
PREFIX  ?= /usr/local
BINDIR  ?= $(PREFIX)/bin
DOCDIR  ?= $(PREFIX)/share/doc/bb5-tools
DATADIR ?= $(PREFIX)/share/bb5-tools
INSTALL ?= install

SRCDIR  = src
OBJDIR  = build
BIN     = $(OBJDIR)/bb5-tools

SRCS    = $(wildcard $(SRCDIR)/*.c)
OBJS    = $(patsubst $(SRCDIR)/%.c, $(OBJDIR)/%.o, $(SRCS))
DEPS    = $(OBJS:.o=.d)

all: $(BIN) uid-launcher

$(OBJDIR):
	mkdir -p $(OBJDIR)

$(BIN): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

$(OBJDIR)/%.o: $(SRCDIR)/%.c | $(OBJDIR)
	$(CC) $(CFLAGS) $(DEPFLAGS) -c $< -o $@

clean:
	rm -rf $(OBJDIR)
	$(MAKE) -C device/uid-launcher clean

install: $(BIN) uid-launcher
	$(INSTALL) -D -m 0755 $(BIN) $(DESTDIR)$(BINDIR)/bb5-tools
	$(INSTALL) -D -m 0644 README.md $(DESTDIR)$(DOCDIR)/README.md
	$(INSTALL) -D -m 0644 docs/trk.md $(DESTDIR)$(DOCDIR)/trk.md
	$(INSTALL) -D -m 0644 device/uid-launcher/build/bb5uidlaunch.sisx \
		$(DESTDIR)$(DATADIR)/bb5uidlaunch.sisx

.PHONY: all clean install e32 sisx uid-launcher

# Generic E32 conversion and SISX packaging entry points. Project-specific
# IDs, package fields and file lists stay in the consuming project's inputs.
e32:
	@test -n "$(E32_INPUT)" -a -n "$(E32_OUTPUT)" || { \
		echo "Usage: make e32 E32_INPUT=<ELF|binary> E32_OUTPUT=<.exe|.ldd> [E32_UID3=0x...]" >&2; exit 2; }
	$(PYTHON) tools/symbian/e32.py "$(E32_INPUT)" "$(E32_OUTPUT)" \
		--uid3 $(or $(E32_UID3),0xE0000BB5) $(E32_OPTIONS)

sisx:
	@test -n "$(SISX_MANIFEST)" -a -n "$(SISX_OUTPUT)" || { \
		echo "Usage: make sisx SISX_MANIFEST=<package.json> SISX_OUTPUT=<package.sisx>" >&2; exit 2; }
	$(PYTHON) tools/symbian/sisx.py --manifest "$(SISX_MANIFEST)" \
		--root "$(or $(SISX_ROOT),.)" --output "$(SISX_OUTPUT)"

uid-launcher:
	$(MAKE) -C device/uid-launcher

-include $(DEPS)
