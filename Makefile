# Copyright 2026 The naati Authors
# SPDX-License-Identifier: Apache-2.0
# naati build. No Python.
GOOSE      ?= build/toolchain/goose
GFLAGS     ?=
CC         ?= cc
ARCH_HARD  := $(if $(filter aarch64 arm64,$(shell uname -m)),-mbranch-protection=standard,$(if $(filter x86_64,$(shell uname -m)),-fcf-protection=full,))
SEC_FLAGS   = -fstack-protector-strong -fstack-clash-protection -ftrivial-auto-var-init=zero $(ARCH_HARD) -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -fPIE -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack -Wformat -Wformat-security
CFLAGS_HARD = -O2 $(SEC_FLAGS) -Wno-unused-function -Wno-unused-variable
LIBS       ?= -lm -pthread
RUNTIME_C   = build/runtime/goose_runtime.c

.PHONY: goose runtime clean awslc zlib-ng libdeflate
goose:
	tools/build-goose.sh

awslc:
	tools/build-awslc.sh

zlib-ng:
	tools/build-zlib-ng.sh

libdeflate:
	tools/build-libdeflate.sh

$(RUNTIME_C): $(GOOSE)
	mkdir -p build/runtime
	$(GOOSE) --emit-runtime $@

runtime: $(RUNTIME_C)

clean:
	rm -rf build/runtime build/obj build/sbin build/ext src/ext tests/unit/ext

# ---- product ----
PREFIX                ?= /usr/local/nginx
CONF_PATH             ?= conf/nginx.conf
ERROR_LOG_PATH        ?= logs/error.log
HTTP_LOG_PATH         ?= logs/access.log
PID_PATH              ?= logs/nginx.pid
CLIENT_BODY_TEMP_PATH ?= client_body_temp
PROXY_TEMP_PATH       ?= proxy_temp
FASTCGI_TEMP_PATH     ?= fastcgi_temp
UWSGI_TEMP_PATH       ?= uwsgi_temp
SCGI_TEMP_PATH        ?= scgi_temp
NGX_USER              ?= nobody
NGX_GROUP             ?=
NGINX_VER             ?= nginx/1.30.8
SBINDIR               ?= /usr/sbin
LICENSEDIR            ?= /usr/share/licenses/naati
DESTDIR               ?=
NGINX_COMPAT          ?= 0
STACK                 ?= 256M
TLS_BACKEND           ?= openssl
AWSLC_DIR             ?= build/deps/awslc
ZLIB_BACKEND          ?= zlib
ZLIB_NG_DIR           ?= build/deps/zlib-ng
USE_LIBDEFLATE        ?= 0
LIBDEFLATE_DIR        ?= build/deps/libdeflate
ADD_MODULES           ?=
ifneq ($(filter-out openssl awslc,$(TLS_BACKEND)),)
$(error unknown TLS_BACKEND '$(TLS_BACKEND)': expected openssl or awslc)
endif
ifneq ($(filter-out zlib zlib-ng,$(ZLIB_BACKEND)),)
$(error unknown ZLIB_BACKEND '$(ZLIB_BACKEND)': expected zlib or zlib-ng)
endif
ifneq ($(filter-out 0 1,$(USE_LIBDEFLATE)),)
$(error unknown USE_LIBDEFLATE '$(USE_LIBDEFLATE)': expected 0 or 1)
endif
ifeq ($(TLS_BACKEND),awslc)
TLS_CFLAGS            := -I$(AWSLC_DIR)/include
TLS_LIBS              := $(AWSLC_DIR)/lib/libssl.a $(AWSLC_DIR)/lib/libcrypto.a
TLS_DEP_LIBS          := $(TLS_LIBS)
else
TLS_CFLAGS            :=
TLS_LIBS              := -lssl -lcrypto
TLS_DEP_LIBS          :=
endif
ifeq ($(ZLIB_BACKEND),zlib-ng)
ZLIB_CFLAGS           := -I$(ZLIB_NG_DIR)/include
ZLIB_LIBS             := $(ZLIB_NG_DIR)/lib/libz.a
ZLIB_DEP_LIBS         := $(ZLIB_LIBS)
else
ZLIB_CFLAGS           :=
ZLIB_LIBS             := -lz
ZLIB_DEP_LIBS         :=
endif
ifeq ($(USE_LIBDEFLATE),1)
ifneq ($(wildcard $(LIBDEFLATE_DIR)/lib/libdeflate.a),)
DEFLATE_CFLAGS        := -DGS_USE_LIBDEFLATE=1 -I$(LIBDEFLATE_DIR)/include
DEFLATE_LIBS          := $(LIBDEFLATE_DIR)/lib/libdeflate.a
DEFLATE_DEP_LIBS      := $(DEFLATE_LIBS)
else
DEFLATE_CFLAGS        := -DGS_USE_LIBDEFLATE=1
DEFLATE_LIBS          := -ldeflate
DEFLATE_DEP_LIBS      :=
endif
else
DEFLATE_CFLAGS        :=
DEFLATE_LIBS          :=
DEFLATE_DEP_LIBS      :=
endif
ifeq ($(filter clean,$(MAKECMDGOALS)),)
-include build/ext/ext.mk
endif
DEP_CFLAGS             = $(TLS_CFLAGS) $(ZLIB_CFLAGS) $(DEFLATE_CFLAGS) $(EXT_CFLAGS)
DEP_LIBS               = $(TLS_DEP_LIBS) $(ZLIB_DEP_LIBS) $(DEFLATE_DEP_LIBS)
NLIBS                  = -lpcre2-8 $(TLS_LIBS) $(ZLIB_LIBS) $(DEFLATE_LIBS) $(EXT_LIBS) -lcrypt
_BE_WANT              := $(TLS_BACKEND)|$(AWSLC_DIR)|$(ZLIB_BACKEND)|$(ZLIB_NG_DIR)|$(USE_LIBDEFLATE)|$(LIBDEFLATE_DIR)|$(DEFLATE_LIBS)|$(ADD_MODULES)
_BE_CUR               := $(shell cat build/obj/.backend 2>/dev/null)
ifeq ($(_BE_WANT),$(_BE_CUR))
_BE_NEED              :=
else
_BE_NEED              := FORCE
endif
_EXT_WANT             := $(ADD_MODULES)
_EXT_CUR              := $(shell cat build/obj/.ext_modules 2>/dev/null)
ifeq ($(_EXT_WANT),$(_EXT_CUR))
_EXT_NEED             := $(if $(and $(wildcard build/ext/ext_meta.goose),$(wildcard build/ext/ext_conf.goose),$(wildcard build/ext/ext_rt.goose),$(wildcard build/ext/ext_native.h),$(wildcard build/ext/ext.mk),$(wildcard src/ext),$(if $(wildcard tests/unit),$(wildcard tests/unit/ext),ok)),,FORCE)
else
_EXT_NEED             := FORCE
endif
_EXT_DEPS             := $(if $(_EXT_NEED),,$(EXT_DEPS))
export NAATI_BE_WANT  := $(_BE_WANT)
export NAATI_EXT_WANT := $(_EXT_WANT)
export NAATI_ADD_MODULES := $(ADD_MODULES)
EXT_GEN                = build/ext/ext_meta.goose
# Compiler identity as NGINX's auto/cc/name computes it (shown by -V).
NGX_COMPILER := gcc $(shell $(CC) -v 2>&1 | sed -n "s/^gcc version \(.*\)/\1/p")
SRC        := $(shell find src -name '*.goose') native/native.h native/io.h native/re.h native/proc.h native/tls.h native/shm.h native/http.h native/rewrite.h native/mods.h native/upstream.h native/gz.h native/stream.h native/cache.h native/uring.h

PREFIX_CLEAN := $(patsubst %/,%,$(PREFIX))
_BC_WANT     := --prefix=$(PREFIX_CLEAN) --conf-path=$(CONF_PATH) --error-log-path=$(ERROR_LOG_PATH) --http-log-path=$(HTTP_LOG_PATH) --pid-path=$(PID_PATH) --http-client-body-temp-path=$(CLIENT_BODY_TEMP_PATH) --http-proxy-temp-path=$(PROXY_TEMP_PATH) --http-fastcgi-temp-path=$(FASTCGI_TEMP_PATH) --http-uwsgi-temp-path=$(UWSGI_TEMP_PATH) --http-scgi-temp-path=$(SCGI_TEMP_PATH)$(if $(NGX_USER), --user=$(NGX_USER))$(if $(NGX_GROUP), --group=$(NGX_GROUP))
_BC_VER      := $(shell sed -n 's/^let NGINX_VER = "\([^"]*\)";$$/\1/p' src/core/build_conf.goose 2>/dev/null)
_BC_CUR      := $(shell sed -n 's/^let NGX_CONFIGURE = "\([^"]*\)";$$/\1/p' src/core/build_conf.goose 2>/dev/null)
_BC_NEED     := $(if $(and $(filter $(NGINX_VER),$(_BC_VER)),$(findstring $(_BC_WANT) ,$(_BC_CUR) )),,FORCE)

.PHONY: FORCE
src/core/build_conf.goose: tools/modules.conf Makefile $(_BC_NEED)
	{ echo '// Copyright 2026 The naati Authors'; \
	  echo '// SPDX-License-Identifier: Apache-2.0'; \
	  echo '// Generated by make from tools/modules.conf. Do not edit.'; \
	  echo 'let NGINX_VER = "$(NGINX_VER)";'; \
	  echo 'let NGX_PREFIX = "$(PREFIX_CLEAN)/";'; \
	  echo 'let NGX_CONF_PATH = "$(CONF_PATH)";'; \
	  echo 'let NGX_ERROR_LOG_PATH = "$(ERROR_LOG_PATH)";'; \
	  echo 'let NGX_HTTP_LOG_PATH = "$(HTTP_LOG_PATH)";'; \
	  echo 'let NGX_PID_PATH = "$(PID_PATH)";'; \
	  echo 'let NGX_CLIENT_BODY_TEMP_PATH = "$(CLIENT_BODY_TEMP_PATH)";'; \
	  echo 'let NGX_PROXY_TEMP_PATH = "$(PROXY_TEMP_PATH)";'; \
	  echo 'let NGX_FASTCGI_TEMP_PATH = "$(FASTCGI_TEMP_PATH)";'; \
	  echo 'let NGX_UWSGI_TEMP_PATH = "$(UWSGI_TEMP_PATH)";'; \
	  echo 'let NGX_SCGI_TEMP_PATH = "$(SCGI_TEMP_PATH)";'; \
	  echo 'let NGX_USER = "$(NGX_USER)";'; \
	  echo 'let NGX_GROUP = "$(NGX_GROUP)";'; \
	  printf 'let NGX_CONFIGURE = "$(_BC_WANT)'; \
	  awk '$$1=="without"{printf " --without-%s", $$2} $$1=="with"{printf " --with-%s", $$2}' tools/modules.conf; \
	  echo '";'; } > $@

build/obj/.backend: $(_BE_NEED)
	@mkdir -p build/obj
	@printf '%s\n' "$$NAATI_BE_WANT" > $@

build/obj/.ext_modules: $(_EXT_NEED)
	@mkdir -p build/obj
	@printf '%s\n' "$$NAATI_EXT_WANT" > $@

$(EXT_GEN): tools/gen-ext.pl build/obj/.ext_modules $(_EXT_DEPS)
	perl tools/gen-ext.pl

build/ext/ext.mk: $(EXT_GEN) ;

.PHONY: nginx naati install
nginx: build/sbin/nginx
build/sbin/nginx: $(RUNTIME_C) $(SRC) $(EXT_GEN) src/core/build_conf.goose build/obj/.backend $(DEP_LIBS)
	mkdir -p build/sbin build/obj
	$(GOOSE) --stack-reserve $(STACK) --include $(CURDIR)/native/native.h -o build/obj/nginx.c src/main.goose
	$(CC) $(CFLAGS_HARD) $(DEP_CFLAGS) -DNGX_COMPILER='"$(NGX_COMPILER)"' -Ibuild/runtime build/obj/nginx.c $(RUNTIME_C) -o $@ $(NLIBS) $(LIBS)

naati: build/sbin/naati
build/sbin/naati: build/sbin/nginx
	cp -f build/sbin/nginx $@

install: build/sbin/naati
	install -d "$(DESTDIR)$(SBINDIR)" "$(DESTDIR)$(LICENSEDIR)"
	install -m 755 build/sbin/naati "$(DESTDIR)$(SBINDIR)/naati"
	install -m 644 LICENSE NOTICE THIRD_PARTY_LICENSES.md "$(DESTDIR)$(LICENSEDIR)/"
	if [ "$(NGINX_COMPAT)" = "1" ]; then ln -sf naati "$(DESTDIR)$(SBINDIR)/nginx"; fi

# Unit tests (-DGS_DEBUG=1): a FAIL line fails the target.
unit: src/core/build_conf.goose $(EXT_GEN) $(RUNTIME_C) $(DEP_LIBS)
	@mkdir -p build/test; fail=0; for t in tests/unit/*_test.goose; do \
	  b=build/test/$$(basename $$t .goose); \
	  out=$$($(GOOSE) --stack-reserve $(STACK) --include $(CURDIR)/native/native.h -o $$b.c $$t 2>&1 && $(CC) -O1 -DGS_DEBUG=1 $(DEP_CFLAGS) -Wno-unused-function -Wno-unused-variable -Ibuild/runtime $$b.c $(RUNTIME_C) -o $$b $(NLIBS) $(LIBS) 2>&1 && $$b 2>&1); echo "$$out" | grep -E "PASS|FAIL" ; \
	  echo "$$out" | grep -q FAIL && fail=1; echo "$$out" | grep -qE "PASS|FAIL" || { echo "$$t: no result"; echo "$$out" | tail -5; fail=1; }; \
	done; exit $$fail

.PHONY: cloc check-license test-ipv6
cloc:
	@printf 'Goose: '; cat $$(find src -name '*.goose') | wc -l; printf 'C:     '; cat native/*.h | wc -l

check-license:
	tools/check-license.sh

test-shm: $(RUNTIME_C) $(EXT_GEN) $(DEP_LIBS)
	mkdir -p build/tests
	$(GOOSE) --include $(CURDIR)/native/native.h -o build/obj/shm_test.c tests/native/shm_test.goose
	$(CC) $(CFLAGS_HARD) $(DEP_CFLAGS) -DGS_DEBUG=1 -Ibuild/runtime build/obj/shm_test.c $(RUNTIME_C) -o build/tests/shm_test $(NLIBS) $(LIBS)
	build/tests/shm_test

test-ipv6: build/sbin/nginx
	tests/ipv6/run.sh build/sbin/nginx

# Debug build (-DGS_DEBUG=1): build/sbin/nginx-debug
debug: build/sbin/nginx-debug
build/sbin/nginx-debug: $(RUNTIME_C) $(SRC) $(EXT_GEN) src/core/build_conf.goose build/obj/.backend $(DEP_LIBS)
	mkdir -p build/sbin build/obj
	$(GOOSE) --stack-reserve $(STACK) --include $(CURDIR)/native/native.h -o build/obj/nginx.c src/main.goose
	$(CC) -O1 -g1 -fno-var-tracking $(SEC_FLAGS) $(DEP_CFLAGS) -Wno-unused-function -Wno-unused-variable -DGS_DEBUG=1 -DNGX_COMPILER='"$(NGX_COMPILER)"' -Ibuild/runtime build/obj/nginx.c $(RUNTIME_C) -o $@ $(NLIBS) $(LIBS)

# Fast development build (cc -O0, -DGS_DEBUG=1): build/sbin/nginx-dev
dev: $(RUNTIME_C) $(SRC) $(EXT_GEN) src/core/build_conf.goose build/obj/.backend $(DEP_LIBS)
	@mkdir -p build/sbin build/obj
	$(GOOSE) --stack-reserve $(STACK) --include $(CURDIR)/native/native.h -o build/obj/nginx-dev.c src/main.goose
	$(CC) -O0 -g -DGS_DEBUG=1 $(DEP_CFLAGS) -Wno-unused-function -Wno-unused-variable -DNGX_COMPILER='"$(NGX_COMPILER)"' -Ibuild/runtime build/obj/nginx-dev.c $(RUNTIME_C) -o build/sbin/nginx-dev $(NLIBS) $(LIBS)

# ---- release (-O3 -march=native -flto) and two-stage PGO builds ----
# Prefers Clang + ThinLTO + lld when available, falling back to GCC + -flto=auto. Override with REL_CC=gcc or REL_CC=clang.
REL_CC      ?= $(shell command -v clang >/dev/null 2>&1 && command -v ld.lld >/dev/null 2>&1 && echo clang || echo $(CC))
REL_IS_CLANG := $(findstring clang,$(REL_CC))
REL_LTO      = $(if $(REL_IS_CLANG),-flto=thin -fuse-ld=lld,-flto=auto)
REL_COMPILER := $(if $(REL_IS_CLANG),$(shell $(REL_CC) --version 2>&1 | sed -n '1s/.*clang version /clang /p'),$(NGX_COMPILER))
CFLAGS_REL   = -O3 -march=native -DGS_SIMD=0 $(REL_LTO) $(SEC_FLAGS) -Wno-unused-function -Wno-unused-variable

.PHONY: release pgo debug
release: build/sbin/nginx-release
build/sbin/nginx-release: $(RUNTIME_C) $(SRC) $(EXT_GEN) src/core/build_conf.goose build/obj/.backend $(DEP_LIBS)
	mkdir -p build/sbin build/obj
	$(GOOSE) --stack-reserve $(STACK) --include $(CURDIR)/native/native.h -o build/obj/nginx.c src/main.goose
	$(REL_CC) $(CFLAGS_REL) $(DEP_CFLAGS) -DNGX_COMPILER='"$(REL_COMPILER)"' -Ibuild/runtime build/obj/nginx.c $(RUNTIME_C) -o $@ $(NLIBS) $(LIBS)

PGO_TRAIN   ?= tools/pgo-train.sh

pgo: build/sbin/nginx-pgo
build/sbin/nginx-pgo: $(RUNTIME_C) $(SRC) $(EXT_GEN) src/core/build_conf.goose $(PGO_TRAIN) build/obj/.backend $(DEP_LIBS)
	mkdir -p build/sbin build/obj/pgo
	rm -rf build/obj/pgo/*
	$(GOOSE) --stack-reserve $(STACK) --include $(CURDIR)/native/native.h -o build/obj/nginx.c src/main.goose
	@set -e; if [ -n "$(REL_IS_CLANG)" ] && command -v llvm-profdata >/dev/null 2>&1; then \
	  $(REL_CC) -O2 -march=native -DGS_SIMD=0 -fprofile-instr-generate=build/obj/pgo/%p.profraw $(SEC_FLAGS) $(DEP_CFLAGS) -Wno-unused-function -Wno-unused-variable -DNGX_COMPILER='"$(REL_COMPILER)"' -Ibuild/runtime build/obj/nginx.c $(RUNTIME_C) -o build/obj/pgo/nginx-gen $(NLIBS) $(LIBS); \
	  sh $(PGO_TRAIN) build/obj/pgo/nginx-gen; \
	  llvm-profdata merge -output=build/obj/pgo/default.profdata build/obj/pgo/*.profraw; \
	  $(REL_CC) $(CFLAGS_REL) $(DEP_CFLAGS) -fprofile-instr-use=build/obj/pgo/default.profdata -mllvm -pgso=false -Wl,-mllvm,-pgso=false -Wno-profile-instr-unprofiled -Wno-profile-instr-out-of-date -DNGX_COMPILER='"$(REL_COMPILER)"' -Ibuild/runtime build/obj/nginx.c $(RUNTIME_C) -o $@ $(NLIBS) $(LIBS); \
	else \
	  PGO_CC="$(if $(REL_IS_CLANG),$(CC),$(REL_CC))"; \
	  PGO_COMP="$(if $(REL_IS_CLANG),$(NGX_COMPILER),$(REL_COMPILER))"; \
	  $$PGO_CC -O2 -march=native -DGS_SIMD=0 -fprofile-generate=build/obj/pgo $(SEC_FLAGS) $(DEP_CFLAGS) -Wno-unused-function -Wno-unused-variable -DNGX_COMPILER="\"$$PGO_COMP\"" -Ibuild/runtime build/obj/nginx.c $(RUNTIME_C) -o build/obj/pgo/nginx-gen $(NLIBS) $(LIBS); \
	  sh $(PGO_TRAIN) build/obj/pgo/nginx-gen; \
	  $$PGO_CC -O3 -march=native -DGS_SIMD=0 -flto=auto -fprofile-use=build/obj/pgo -fprofile-correction $(SEC_FLAGS) $(DEP_CFLAGS) -Wno-unused-function -Wno-unused-variable -DNGX_COMPILER="\"$$PGO_COMP\"" -Ibuild/runtime build/obj/nginx.c $(RUNTIME_C) -o $@ $(NLIBS) $(LIBS); \
	fi
