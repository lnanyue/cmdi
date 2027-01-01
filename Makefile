CC      ?= gcc
CFLAGS  ?= -O2 -std=c11 -Wall -Wextra -Wshadow -Wconversion -Iinclude -Isrc
PY      ?= python3
AR      ?= ar
PREFIX  ?= /usr/local
DESTDIR ?=
UNAME_S := $(shell uname -s)

VERSION := 4.1.0
API_VER := 6

BUILD    := build
CORPUS   := corpus/corpus.tsv
SELFTEST := tests/selftest.tsv

ENGINE_SRCS := src/cmdi_engine.c src/cmdi_classify.c src/cmdi_decode.c
PARSER_SRC  := src/cmdi_parser.c
RULES_SRCS  := src/cmdi_rules.c src/cmdi_rules_data.c
CLI_SRC     := src/cmdi_cli.c
DEMO_SRC    := demo/cmdi_demo.c
CORE_OBJS   := $(BUILD)/cmdi_engine.o $(BUILD)/cmdi_classify.o $(BUILD)/cmdi_decode.o \
               $(BUILD)/cmdi_parser.o $(BUILD)/cmdi_rules.o $(BUILD)/cmdi_rules_data.o
LIB         := $(BUILD)/libcmdi.a

ifeq ($(UNAME_S),Darwin)
  SHARED_LIB := $(BUILD)/libcmdi.dylib
  SHARED_FLAGS := -dynamiclib -install_name @rpath/libcmdi.dylib \
                  -compatibility_version $(API_VER) -current_version $(VERSION)
else
  SHARED_LIB := $(BUILD)/libcmdi.so.$(VERSION)
  SHARED_LINK := $(BUILD)/libcmdi.so.$(API_VER)
  SHARED_FLAGS := -shared -Wl,-soname,libcmdi.so.$(API_VER) -Wl,--version-script=src/libcmdi.ver
endif

LIB_CFLAGS := $(CFLAGS) -fPIC -fvisibility=hidden

.PHONY: all lib shared baseline eval test asan demo example install uninstall clean gate exports fuzz

all: $(LIB) $(SHARED_LIB) $(BUILD)/cmdi

$(BUILD)/cmdi_demo: $(DEMO_SRC) $(LIB) include/cmdi.h | $(BUILD)
	$(CC) $(CFLAGS) $(DEMO_SRC) $(LIB) -o $@

demo: $(BUILD)/cmdi_demo
	@echo "== demo/cmdi_demo =="
	@$(BUILD)/cmdi_demo

EXAMPLE_SRC := examples/quickstart.c

example: $(LIB) $(BUILD)/quickstart
	@echo "== examples/quickstart =="
	@$(BUILD)/quickstart

$(BUILD)/quickstart: $(EXAMPLE_SRC) $(LIB) include/cmdi.h | $(BUILD)
	$(CC) $(CFLAGS) $(EXAMPLE_SRC) $(LIB) -o $@

$(BUILD):
	mkdir -p $(BUILD)

EVAL_HDR := src/cmdi_eval.h src/cmdi_util.h src/cmdi_internal.h src/cmdi_parser.h include/cmdi.h

$(BUILD)/cmdi_engine.o: src/cmdi_engine.c $(EVAL_HDR) | $(BUILD)
	$(CC) $(LIB_CFLAGS) -c src/cmdi_engine.c -o $@

$(BUILD)/cmdi_classify.o: src/cmdi_classify.c $(EVAL_HDR) | $(BUILD)
	$(CC) $(LIB_CFLAGS) -c src/cmdi_classify.c -o $@

$(BUILD)/cmdi_decode.o: src/cmdi_decode.c $(EVAL_HDR) | $(BUILD)
	$(CC) $(LIB_CFLAGS) -c src/cmdi_decode.c -o $@

$(BUILD)/cmdi_parser.o: $(PARSER_SRC) src/cmdi_internal.h src/cmdi_parser.h include/cmdi.h | $(BUILD)
	$(CC) $(LIB_CFLAGS) -c $(PARSER_SRC) -o $@

$(BUILD)/cmdi_rules.o: src/cmdi_rules.c src/cmdi_internal.h include/cmdi.h | $(BUILD)
	$(CC) $(LIB_CFLAGS) -c src/cmdi_rules.c -o $@

$(BUILD)/cmdi_rules_data.o: src/cmdi_rules_data.c src/cmdi_internal.h include/cmdi.h | $(BUILD)
	$(CC) $(LIB_CFLAGS) -c src/cmdi_rules_data.c -o $@

$(LIB): $(CORE_OBJS)
	$(AR) rcs $@ $(CORE_OBJS)

ifeq ($(UNAME_S),Darwin)
$(SHARED_LIB): $(CORE_OBJS) | $(BUILD)
	$(CC) $(SHARED_FLAGS) $(CORE_OBJS) -o $@
else
$(SHARED_LIB): $(CORE_OBJS) | $(BUILD)
	$(CC) $(SHARED_FLAGS) $(CORE_OBJS) -o $@
	ln -sf libcmdi.so.$(VERSION) $(SHARED_LINK)
	ln -sf libcmdi.so.$(API_VER) $(BUILD)/libcmdi.so
endif
shared: $(SHARED_LIB)

$(BUILD)/cmdi: $(CLI_SRC) $(LIB) include/cmdi.h | $(BUILD)
	$(CC) $(CFLAGS) $(CLI_SRC) $(LIB) -o $@

$(BUILD)/baseline_runner: baseline/baseline_runner.c baseline/doc_original.inc | $(BUILD)
	$(CC) -O2 -std=c11 -Wall -Wextra baseline/baseline_runner.c -o $@

baseline: $(BUILD)/baseline_runner

test: $(BUILD)/cmdi $(BUILD)/cmdi_demo $(SELFTEST)
	./$(BUILD)/cmdi --selftest
	./$(BUILD)/cmdi --info
	./$(BUILD)/cmdi_demo > /dev/null

eval: $(BUILD)/cmdi $(BUILD)/baseline_runner $(CORPUS)
	$(PY) tools/eval.py

# ---- 质量门禁：圈复杂度 <= 16 + 评测指标不回退 ----
gate:
	$(PY) -m lizard -l c --csv src demo examples | awk -F, '$$2 > 16 { n++ } END { if (n > 0) { print "CCN>16: " n " functions"; exit 1 } }'
	$(PY) tools/metrics_gate.py

# ---- 导出符号检查：共享库仅 5 个 cmdi_* 公共符号 ----
exports:
ifeq ($(UNAME_S),Darwin)
	nm -gU $(SHARED_LIB) | awk '$$3 ~ /^_cmdi_/ { n++ } END { if (n != 8) { print "exported cmdi_*: " n; exit 1 } }'
else
	nm -D --defined-only $(SHARED_LIB) | awk '$$3 ~ /^cmdi_/ { n++ } END { if (n != 8) { print "exported cmdi_*: " n; exit 1 } }'
endif

# ---- 覆盖率引导模糊测试（libFuzzer + ASan/UBSan；需要 clang，Apple clang 无 libFuzzer） ----
FUZZ_SECONDS ?= 60

ifeq ($(UNAME_S),Darwin)
fuzz:
	@echo "make fuzz: Apple clang 不带 libFuzzer，请在 Linux/clang 或 CI（fuzz job）上运行"
	@exit 2
else
fuzz: $(BUILD)/fuzz_eval $(BUILD)/fuzz_seeds
	mkdir -p $(BUILD)/fuzz_corpus
	$(BUILD)/fuzz_eval $(BUILD)/fuzz_corpus $(BUILD)/fuzz_seeds -max_total_time=$(FUZZ_SECONDS) -print_final_stats=1

$(BUILD)/fuzz_eval: fuzz/fuzz_eval.c $(ENGINE_SRCS) $(PARSER_SRC) $(RULES_SRCS) include/cmdi.h | $(BUILD)
	clang -O1 -g -std=c11 -Wall -fsanitize=fuzzer,address,undefined -Iinclude -Isrc \
		fuzz/fuzz_eval.c $(ENGINE_SRCS) $(PARSER_SRC) $(RULES_SRCS) -o $@

$(BUILD)/fuzz_seeds: tools/make_fuzz_seeds.py $(CORPUS) corpus/syntax_adv.tsv corpus/benign_hard.tsv $(SELFTEST) | $(BUILD)
	$(PY) tools/make_fuzz_seeds.py $@
endif

asan: $(CORPUS) $(SELFTEST) | $(BUILD)
	$(CC) -O1 -g -std=c11 -fsanitize=address,undefined -fno-omit-frame-pointer -Iinclude -Isrc \
		-Wall -Wextra $(ENGINE_SRCS) $(PARSER_SRC) $(RULES_SRCS) $(CLI_SRC) -o $(BUILD)/cmdi_asan
	./$(BUILD)/cmdi_asan --selftest
	./$(BUILD)/cmdi_asan -f $(CORPUS) > /dev/null
	./$(BUILD)/cmdi_asan --fuzz 300000

$(BUILD)/cmdi.pc: Makefile | $(BUILD)
	@printf '%s\n' \
	  'prefix=$(PREFIX)' \
	  'exec_prefix=$${prefix}' \
	  'libdir=$${exec_prefix}/lib' \
	  'includedir=$${prefix}/include' \
	  'NAME=cmdi' \
	  'Description=Protocol-agnostic command injection detection engine' \
	  'Version=$(VERSION)' \
	  'Libs: -L$${libdir} -lcmdi' \
	  'Cflags: -I$${includedir}' > $@

install: all $(BUILD)/cmdi.pc
	install -d $(DESTDIR)$(PREFIX)/lib $(DESTDIR)$(PREFIX)/include $(DESTDIR)$(PREFIX)/bin \
	           $(DESTDIR)$(PREFIX)/lib/pkgconfig $(DESTDIR)$(PREFIX)/share/cmdi
	install -m 644 $(LIB) $(DESTDIR)$(PREFIX)/lib/
ifeq ($(UNAME_S),Darwin)
	install -m 755 $(SHARED_LIB) $(DESTDIR)$(PREFIX)/lib/
else
	install -m 755 $(SHARED_LIB) $(DESTDIR)$(PREFIX)/lib/
	ln -sf libcmdi.so.$(VERSION) $(DESTDIR)$(PREFIX)/lib/libcmdi.so.$(API_VER)
	ln -sf libcmdi.so.$(API_VER) $(DESTDIR)$(PREFIX)/lib/libcmdi.so
endif
	install -m 644 include/cmdi.h $(DESTDIR)$(PREFIX)/include/
	install -m 644 $(BUILD)/cmdi.pc $(DESTDIR)$(PREFIX)/lib/pkgconfig/
	install -m 755 $(BUILD)/cmdi $(DESTDIR)$(PREFIX)/bin/
	install -m 644 $(SELFTEST) $(DESTDIR)$(PREFIX)/share/cmdi/

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/lib/libcmdi.a \
	      $(DESTDIR)$(PREFIX)/lib/libcmdi.dylib $(DESTDIR)$(PREFIX)/lib/libcmdi.so* \
	      $(DESTDIR)$(PREFIX)/include/cmdi.h \
	      $(DESTDIR)$(PREFIX)/lib/pkgconfig/cmdi.pc \
	      $(DESTDIR)$(PREFIX)/bin/cmdi
	rm -rf $(DESTDIR)$(PREFIX)/share/cmdi

clean:
	rm -rf $(BUILD)
