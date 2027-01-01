# cmdi — 命令注入检测引擎：构建、规则编译、对照评测、共享库、安装与内存安全检查
#
# 产物边界：
#   libcmdi.a / libcmdi.{so,dylib} = 纯命令检测引擎（parser + engine + classify/decode + ruleset）
#   build/cmdi                     = 命令行工具（仅链接引擎静态库，不属于引擎库）
#   build/cmdi_demo                = 演示程序（静态链接引擎库，make demo 运行）
CC      ?= gcc
CFLAGS  ?= -O2 -std=c11 -Wall -Wextra -Wshadow -Wconversion -Iinclude -Isrc
PY      ?= python3
AR      ?= ar
PREFIX  ?= /usr/local
DESTDIR ?=
UNAME_S := $(shell uname -s)

VERSION := 3.6.0
API_VER := 4

BUILD   := build
BLOB    := rules/cmdi_rules.blob
SPEC    := rules/rules.yaml
CORPUS  := corpus/corpus.tsv

ENGINE_SRCS := src/cmdi_engine.c src/cmdi_classify.c src/cmdi_decode.c
PARSER_SRC  := src/cmdi_parser.c
RULESET_SRC := src/cmdi_ruleset.c
CLI_SRC     := src/cmdi_cli.c
DEMO_SRC    := demo/cmdi_demo.c
# 引擎库 = parser（文法）+ engine（状态机/结算）+ classify/decode（词分类/解码）+ ruleset（规则加载）
CORE_OBJS   := $(BUILD)/cmdi_engine.o $(BUILD)/cmdi_classify.o $(BUILD)/cmdi_decode.o \
               $(BUILD)/cmdi_parser.o $(BUILD)/cmdi_ruleset.o
LIB         := $(BUILD)/libcmdi.a

# 共享库：Linux 为 .so（带 SONAME 与版本脚本，仅导出公共 API）；macOS 为 .dylib
ifeq ($(UNAME_S),Darwin)
  SHARED_LIB := $(BUILD)/libcmdi.dylib
  SHARED_FLAGS := -dynamiclib -install_name @rpath/libcmdi.dylib \
                  -compatibility_version $(API_VER) -current_version $(VERSION)
else
  SHARED_LIB := $(BUILD)/libcmdi.so.$(VERSION)
  SHARED_LINK := $(BUILD)/libcmdi.so.$(API_VER)
  SHARED_FLAGS := -shared -Wl,-soname,libcmdi.so.$(API_VER)
endif

LIB_CFLAGS := $(CFLAGS) -fPIC -fvisibility=hidden

.PHONY: all lib shared rules baseline eval test asan demo example install uninstall clean

all: $(LIB) $(SHARED_LIB) $(BUILD)/cmdi $(BLOB)

# ---- 演示程序（内置用例 / 交互 / 单条 / 批量）与最小集成示例 ----
$(BUILD)/cmdi_demo: $(DEMO_SRC) $(LIB) include/cmdi.h | $(BUILD)
	$(CC) $(CFLAGS) $(DEMO_SRC) $(LIB) -o $@

demo: $(BUILD)/cmdi_demo $(BLOB)
	@echo "== demo/cmdi_demo =="
	@$(BUILD)/cmdi_demo -r $(BLOB)

EXAMPLE_SRC := examples/quickstart.c

example: $(LIB) $(BLOB) $(BUILD)/quickstart
	@echo "== examples/quickstart =="
	@$(BUILD)/quickstart $(BLOB)

$(BUILD)/quickstart: $(EXAMPLE_SRC) $(LIB) include/cmdi.h | $(BUILD)
	$(CC) $(CFLAGS) $(EXAMPLE_SRC) $(LIB) -o $@

$(BUILD):
	mkdir -p $(BUILD)

# ---- 规则：人维护的 YAML -> 编译为独立二进制规则包（运行期加载） ----
rules: $(BLOB)

$(BLOB): $(SPEC) tools/rulec.py include/cmdi.h src/cmdi_internal.h | $(BUILD)
	$(PY) tools/rulec.py $(SPEC) $(BLOB)

# ---- 引擎库（只含 parser + engine + classify/decode + ruleset，不含协议层、CLI 与规则数据） ----
EVAL_HDR := src/cmdi_eval.h src/cmdi_util.h src/cmdi_internal.h src/cmdi_parser.h include/cmdi.h

$(BUILD)/cmdi_engine.o: src/cmdi_engine.c $(EVAL_HDR) | $(BUILD)
	$(CC) $(LIB_CFLAGS) -c src/cmdi_engine.c -o $@

$(BUILD)/cmdi_classify.o: src/cmdi_classify.c $(EVAL_HDR) | $(BUILD)
	$(CC) $(LIB_CFLAGS) -c src/cmdi_classify.c -o $@

$(BUILD)/cmdi_decode.o: src/cmdi_decode.c $(EVAL_HDR) | $(BUILD)
	$(CC) $(LIB_CFLAGS) -c src/cmdi_decode.c -o $@

$(BUILD)/cmdi_parser.o: $(PARSER_SRC) src/cmdi_internal.h src/cmdi_parser.h include/cmdi.h | $(BUILD)
	$(CC) $(LIB_CFLAGS) -c $(PARSER_SRC) -o $@

$(BUILD)/cmdi_ruleset.o: $(RULESET_SRC) src/cmdi_internal.h include/cmdi.h | $(BUILD)
	$(CC) $(LIB_CFLAGS) -c $(RULESET_SRC) -o $@

$(LIB): $(CORE_OBJS)
	$(AR) rcs $@ $(CORE_OBJS)

# ---- 共享库（导出符号仅 CMDI_API，可用 nm -D 检查） ----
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

# ---- 命令行工具（独立可执行，仅链接引擎库） ----
$(BUILD)/cmdi: $(CLI_SRC) $(LIB) include/cmdi.h | $(BUILD)
	$(CC) $(CFLAGS) $(CLI_SRC) $(LIB) -o $@

# ---- 对照基线运行器 ----
$(BUILD)/baseline_runner: baseline/baseline_runner.c baseline/doc_original.inc | $(BUILD)
	$(CC) -O2 -std=c11 -Wall -Wextra baseline/baseline_runner.c -o $@

baseline: $(BUILD)/baseline_runner

# ---- 测试 / 评测 / 安全检查 ----
test: $(BUILD)/cmdi $(BUILD)/cmdi_demo $(BLOB)
	$(PY) tools/rulec.py --check
	./$(BUILD)/cmdi -r $(BLOB)
	./$(BUILD)/cmdi_demo -r $(BLOB) > /dev/null

eval: $(BUILD)/cmdi $(BUILD)/baseline_runner $(BLOB) $(CORPUS)
	$(PY) tools/eval.py

asan: $(BLOB) $(CORPUS) | $(BUILD)
	$(CC) -O1 -g -std=c11 -fsanitize=address,undefined -fno-omit-frame-pointer -Iinclude -Isrc \
		-Wall -Wextra $(ENGINE_SRCS) $(PARSER_SRC) $(RULESET_SRC) $(CLI_SRC) -o $(BUILD)/cmdi_asan
	./$(BUILD)/cmdi_asan -r $(BLOB) --selftest
	./$(BUILD)/cmdi_asan -r $(BLOB) -f $(CORPUS) > /dev/null
	./$(BUILD)/cmdi_asan -r $(BLOB) --fuzz 300000

# ---- 安装（引擎库 + 头文件 + pkg-config + CLI + 规则包） ----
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
	install -m 644 $(BLOB) $(DESTDIR)$(PREFIX)/share/cmdi/
	install -m 644 rules/selftest.tsv $(DESTDIR)$(PREFIX)/share/cmdi/

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/lib/libcmdi.a \
	      $(DESTDIR)$(PREFIX)/lib/libcmdi.dylib $(DESTDIR)$(PREFIX)/lib/libcmdi.so* \
	      $(DESTDIR)$(PREFIX)/include/cmdi.h \
	      $(DESTDIR)$(PREFIX)/lib/pkgconfig/cmdi.pc \
	      $(DESTDIR)$(PREFIX)/bin/cmdi
	rm -rf $(DESTDIR)$(PREFIX)/share/cmdi

clean:
	rm -rf $(BUILD)
