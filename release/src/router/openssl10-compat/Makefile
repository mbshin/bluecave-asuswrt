# OpenSSL 1.0.0 ABI shim -> OpenSSL 3.5 (Blue Cave NG). See crypto_compat.c.
include ../common.mak

OSSL3 := $(abspath $(TOP)/openssl-3.5)
SHIM := $(abspath $(CURDIR))

# gcc 4.8 / uClibc 0.9.33: no -fstack-protector-strong, no -fno-semantic-interposition,
# and no SSP at all (the toolchain's libc has no __stack_chk_fail/__stack_chk_guard)
CFLAGS += -fPIC -Os -Wall -Wno-deprecated-declarations $(EXTRACFLAGS) \
	-fvisibility=hidden \
	-DOPENSSL_API_COMPAT=0x10100000L -I$(OSSL3)/include
SHARED_FLAGS := $(EXTRALDFLAGS) -shared -Wl,--gc-sections -Wl,-z,defs \
	-Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack

all: libcrypto.so.1.0.0 libssl.so.1.0.0 check ldscripts

# --no-as-needed keeps DT_NEEDED on the 3.x libs, so same-name 1.0 symbols
# resolve from them by name.
libcrypto.so.1.0.0: crypto_compat.o
	$(CC) $(SHARED_FLAGS) -Wl,-soname,libcrypto.so.1.0.0 -o $@ $< \
		-Wl,--no-as-needed $(OSSL3)/libcrypto.so.3

libssl.so.1.0.0: ssl_compat.o libcrypto.so.1.0.0
	$(CC) $(SHARED_FLAGS) -Wl,-soname,libssl.so.1.0.0 -o $@ ssl_compat.o \
		-Wl,--no-as-needed $(OSSL3)/libssl.so.3 $(OSSL3)/libcrypto.so.3

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

# Fail the build if any symbol the prebuilt blobs import can't be resolved
# from shim ∪ libcrypto.so.3 ∪ libssl.so.3.
check: libcrypto.so.1.0.0 libssl.so.1.0.0
	@for f in libcrypto.so.1.0.0 libssl.so.1.0.0 $(OSSL3)/libcrypto.so.3 $(OSSL3)/libssl.so.3; do \
		$(CROSS_COMPILE)readelf --dyn-syms -W $$f | awk '$$7!="UND" && $$5!="LOCAL" {print $$8}' | sed 's/@.*//'; \
	done | LC_ALL=C sort -u > exported.txt
	@LC_ALL=C comm -23 required-symbols.txt exported.txt > missing.txt; \
	if [ -s missing.txt ]; then echo "openssl10-compat: unresolved symbols:"; cat missing.txt; exit 1; fi; \
	echo "openssl10-compat: all $$(wc -l < required-symbols.txt) required symbols resolvable"

# Prebuilt ASUS objects and .so blobs (rc's obd_monitor.o, libvpn, libamas-utils,
# libletsencrypt, ...) were built against 1.0 and need symbols only the shim has,
# while every Makefile links plain -L$(TOP)/openssl -lcrypto -lssl. Replace the
# dev symlinks with linker scripts that add the shim AS_NEEDED: consumers that
# use a 1.0-only symbol get DT_NEEDED on the shim, others are unchanged, and
# ld can resolve the blobs' own DT_NEEDED libcrypto.so.1.0.0/libssl.so.1.0.0.
ldscripts: check
	rm -f $(OSSL3)/libcrypto.so $(OSSL3)/libssl.so
	echo 'INPUT($(OSSL3)/libcrypto.so.3 AS_NEEDED($(SHIM)/libcrypto.so.1.0.0))' > $(OSSL3)/libcrypto.so
	echo 'INPUT($(OSSL3)/libssl.so.3 AS_NEEDED($(SHIM)/libssl.so.1.0.0 $(SHIM)/libcrypto.so.1.0.0 $(OSSL3)/libcrypto.so.3))' > $(OSSL3)/libssl.so

install: all
	install -D libcrypto.so.1.0.0 $(INSTALLDIR)$(INSTALLSUBDIR)/usr/lib/libcrypto.so.1.0.0
	install -D libssl.so.1.0.0 $(INSTALLDIR)$(INSTALLSUBDIR)/usr/lib/libssl.so.1.0.0
	$(if $(RTCONFIG_DEBUG),,$(STRIP) $(INSTALLDIR)$(INSTALLSUBDIR)/usr/lib/libcrypto.so.1.0.0)
	$(if $(RTCONFIG_DEBUG),,$(STRIP) $(INSTALLDIR)$(INSTALLSUBDIR)/usr/lib/libssl.so.1.0.0)

clean:
	rm -f *.o libcrypto.so.1.0.0 libssl.so.1.0.0 exported.txt missing.txt

.PHONY: all check ldscripts install clean
