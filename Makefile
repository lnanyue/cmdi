# cmdi_v2 — 构建、规则编译、对照评测、服务、共享库、安装与内存安全检查
#
# 产物边界：
#   libcmdi_v2.a / libcmdi_v2.{so,dylib}  = 纯命令检测引擎（parser + engine + ruleset），不含协议层
#   libcmdi_http.a                        = WAF 框架侧 HTTP/1.x 上下文适配层（可选，waf/cmdi_http.c）
CC      ?= gcc
CFLAGS  ?= -O2 -std=c11 -Wall -Wextra -Wshadow -Wconversion -Iinclude -Isrc
PY      ?= python3
AR      ?= ar
PREFIX  ?= /usr/local
DESTDIR ?=
UNAME_S := $(shell uname -s)

VERSION := 3.5.0
API_VER := 4

BUILD   := build
BLOB    := rules/cmdi_rules.blob
SPEC    := rules/rules.yaml
CORPUS  := corpus/corpus.tsv

ENGINE_SRCS := src/cmdi_engine.c src/cmdi_classify.c src/cmdi_decode.c
PARSER_SRC  := src/cmdi_parser.c
RULESET_SRC := src/cmdi_ruleset.c
CLI_SRC     := src/cmdi_cli.c
HTTP_SRC    := waf/cmdi_http.c
SERVICE_SRC := service/cmdi_wafd.c
# 引擎库 = parser（文法）+ engine（状态机/结算）+ classify/decode（词分类/解码）+ ruleset（规则加载）
CORE_OBJS   := $(BUILD)/cmdi_engine.o $(BUILD)/cmdi_classify.o $(BUILD)/cmdi_decode.o \
               $(BUILD)/cmdi_parser.o $(BUILD)/cmdi_ruleset.o
HTTP_OBJ    := $(BUILD)/cmdi_http.o
LIB         := $(BUILD)/libcmdi_v2.a
HTTP_LIB    := $(BUILD)/libcmdi_http.a

# 共享库：Linux 为 .so（带 SONAME 与版本脚本，仅导出公共 API）；macOS 为 .dylib
ifeq ($(UNAME_S),Darwin)
  SHARED_LIB := $(BUILD)/libcmdi_v2.dylib
  SHARED_FLAGS := -dynamiclib -install_name @rpath/libcmdi_v2.dylib \
                  -compatibility_version $(API_VER) -current_version $(VERSION)
else
  SHARED_LIB := $(BUILD)/libcmdi_v2.so.$(VERSION)
  SHARED_LINK := $(BUILD)/libcmdi_v2.so.$(API_VER)
  SHARED_FLAGS := -shared -Wl,-soname,libcmdi_v2.so.$(API_VER)
endif

LIB_CFLAGS := $(CFLAGS) -fPIC -fvisibility=hidden

.PHONY: all lib shared rules baseline eval test asan bench service example install uninstall clean

all: $(LIB) $(HTTP_LIB) $(SHARED_LIB) $(BUILD)/cmdi_v2 $(BUILD)/cmdi_wafd $(BLOB)

# ---- 最小集成示例（纯静态链接，验证引擎库公共 API 可用） ----
EXAMPLE_SRC := examples/quickstart.c

example: $(LIB) $(BLOB) $(BUILD)/quickstart
	@echo "== examples/quickstart =="
	@$(BUILD)/quickstart $(BLOB)

$(BUILD)/quickstart: $(EXAMPLE_SRC) $(LIB) include/cmdi_v2.h | $(BUILD)
	$(CC) $(CFLAGS) $(EXAMPLE_SRC) $(LIB) -o $@

$(BUILD):
	mkdir -p $(BUILD)

# ---- 规则：人维护的 TSV -> 编译为独立二进制规则包（运行期加载） ----
rules: $(BLOB)

$(BLOB): $(SPEC) tools/rulec.py include/cmdi_v2.h src/cmdi_internal.h | $(BUILD)
	$(PY) tools/rulec.py $(SPEC) $(BLOB)

# ---- 引擎库（只含 parser + engine + classify/decode + ruleset，不含协议层、CLI 与规则数据） ----
EVAL_HDR := src/cmdi_eval.h src/cmdi_util.h src/cmdi_internal.h src/cmdi_parser.h include/cmdi_v2.h

$(BUILD)/cmdi_engine.o: src/cmdi_engine.c $(EVAL_HDR) | $(BUILD)
	$(CC) $(LIB_CFLAGS) -c src/cmdi_engine.c -o $@

$(BUILD)/cmdi_classify.o: src/cmdi_classify.c $(EVAL_HDR) | $(BUILD)
	$(CC) $(LIB_CFLAGS) -c src/cmdi_classify.c -o $@

$(BUILD)/cmdi_decode.o: src/cmdi_decode.c $(EVAL_HDR) | $(BUILD)
	$(CC) $(LIB_CFLAGS) -c src/cmdi_decode.c -o $@

$(BUILD)/cmdi_parser.o: $(PARSER_SRC) src/cmdi_internal.h src/cmdi_parser.h include/cmdi_v2.h | $(BUILD)
	$(CC) $(LIB_CFLAGS) -c $(PARSER_SRC) -o $@

$(BUILD)/cmdi_ruleset.o: $(RULESET_SRC) src/cmdi_internal.h include/cmdi_v2.h | $(BUILD)
	$(CC) $(LIB_CFLAGS) -c $(RULESET_SRC) -o $@

$(LIB): $(CORE_OBJS)
	$(AR) rcs $@ $(CORE_OBJS)

# ---- WAF 适配层（HTTP/1.x 上下文取参与解码，独立静态库；不属于引擎库） ----
$(HTTP_OBJ): $(HTTP_SRC) include/cmdi_http.h include/cmdi_v2.h src/cmdi_util.h | $(BUILD)
	$(CC) $(LIB_CFLAGS) -c $(HTTP_SRC) -o $@

$(HTTP_LIB): $(HTTP_OBJ)
	$(AR) rcs $@ $(HTTP_OBJ)

# ---- 共享库（导出符号仅 CMDI_API，可用 nm -D 检查） ----
ifeq ($(UNAME_S),Darwin)
$(SHARED_LIB): $(CORE_OBJS) | $(BUILD)
	$(CC) $(SHARED_FLAGS) $(CORE_OBJS) -o $@
else
$(SHARED_LIB): $(CORE_OBJS) | $(BUILD)
	$(CC) $(SHARED_FLAGS) $(CORE_OBJS) -o $@
	ln -sf libcmdi_v2.so.$(VERSION) $(SHARED_LINK)
	ln -sf libcmdi_v2.so.$(API_VER) $(BUILD)/libcmdi_v2.so
endif
shared: $(SHARED_LIB)

# ---- 命令行工具与检测服务（独立可执行，链接引擎库 + WAF 适配层） ----
$(BUILD)/cmdi_v2: $(CLI_SRC) $(LIB) $(HTTP_LIB) include/cmdi_v2.h include/cmdi_http.h | $(BUILD)
	$(CC) $(CFLAGS) $(CLI_SRC) $(LIB) $(HTTP_LIB) -o $@

$(BUILD)/cmdi_wafd: $(SERVICE_SRC) $(LIB) $(HTTP_LIB) include/cmdi_v2.h include/cmdi_http.h | $(BUILD)
	$(CC) $(CFLAGS) $(SERVICE_SRC) $(LIB) $(HTTP_LIB) -lpthread -o $@
service: $(BUILD)/cmdi_wafd

# ---- 基准/压测工具 ----
$(BUILD)/blaze_run: benchmark/blaze_run.c $(LIB) $(HTTP_LIB) include/cmdi_v2.h include/cmdi_http.h | $(BUILD)
	$(CC) $(CFLAGS) benchmark/blaze_run.c $(LIB) $(HTTP_LIB) -o $@

$(BUILD)/loadgen: benchmark/loadgen.c | $(BUILD)
	$(CC) $(CFLAGS) benchmark/loadgen.c -lpthread -o $@

$(BUILD)/baseline_runner: baseline/baseline_runner.c baseline/doc_original.inc | $(BUILD)
	$(CC) -O2 -std=c11 -Wall -Wextra baseline/baseline_runner.c -o $@

bench: $(BUILD)/blaze_run $(BUILD)/loadgen
	@echo "built: $(BUILD)/blaze_run (BlazeHTTP runner), $(BUILD)/loadgen (HTTP load generator)"

# ---- 语料与基线对照运行器 ----
baseline: $(BUILD)/baseline_runner

# ---- 测试 / 评测 / 安全检查 ----
test: $(BUILD)/cmdi_v2 $(BUILD)/cmdi_wafd $(BLOB)
	$(PY) tools/rulec.py --check
	./$(BUILD)/cmdi_v2 -r $(BLOB)
	$(PY) tools/test_service.py $(BUILD)/cmdi_wafd $(BLOB)

eval: $(BUILD)/cmdi_v2 $(BUILD)/baseline_runner $(BLOB) $(CORPUS)
	$(PY) tools/eval.py

asan: $(BLOB) $(CORPUS) | $(BUILD)
	$(CC) -O1 -g -std=c11 -fsanitize=address,undefined -fno-omit-frame-pointer -Iinclude -Isrc \
		-Wall -Wextra $(ENGINE_SRCS) $(PARSER_SRC) $(RULESET_SRC) $(HTTP_SRC) $(CLI_SRC) -o $(BUILD)/cmdi_v2_asan
	./$(BUILD)/cmdi_v2_asan -r $(BLOB) --selftest
	./$(BUILD)/cmdi_v2_asan -r $(BLOB) -f $(CORPUS) > /dev/null
	./$(BUILD)/cmdi_v2_asan -r $(BLOB) --fuzz 300000
	./$(BUILD)/cmdi_v2_asan -r $(BLOB) --fuzz-http 100000

# ---- 安装（引擎库 + 可选 WAF 适配层 + 头文件 + pkg-config + CLI + 服务 + 规则包） ----
$(BUILD)/cmdi_v2.pc: Makefile | $(BUILD)
	@printf '%s\n' \
	  'prefix=$(PREFIX)' \
	  'exec_prefix=$${prefix}' \
	  'libdir=$${exec_prefix}/lib' \
	  'includedir=$${prefix}/include' \
	  'NAME=cmdi_v2' \
	  'Description=Protocol-agnostic command injection detection engine (V$(word 1,$(subst ., ,$(VERSION))))' \
	  'Version=$(VERSION)' \
	  'Libs: -L$${libdir} -lcmdi_v2' \
	  'Cflags: -I$${includedir}' > $@

$(BUILD)/cmdi_http.pc: Makefile | $(BUILD)
	@printf '%s\n' \
	  'prefix=$(PREFIX)' \
	  'exec_prefix=$${prefix}' \
	  'libdir=$${exec_prefix}/lib' \
	  'includedir=$${prefix}/include' \
	  'NAME=cmdi_http' \
	  'Description=Optional HTTP/1.x context adapter for cmdi_v2 (WAF framework layer)' \
	  'Version=$(VERSION)' \
	  'Requires: cmdi_v2' \
	  'Libs: -L$${libdir} -lcmdi_http' \
	  'Cflags: -I$${includedir}' > $@

install: all $(BUILD)/cmdi_v2.pc $(BUILD)/cmdi_http.pc
	install -d $(DESTDIR)$(PREFIX)/lib $(DESTDIR)$(PREFIX)/include $(DESTDIR)$(PREFIX)/bin \
	           $(DESTDIR)$(PREFIX)/lib/pkgconfig $(DESTDIR)$(PREFIX)/share/cmdi_v2
	install -m 644 $(LIB) $(HTTP_LIB) $(DESTDIR)$(PREFIX)/lib/
ifeq ($(UNAME_S),Darwin)
	install -m 755 $(SHARED_LIB) $(DESTDIR)$(PREFIX)/lib/
else
	install -m 755 $(SHARED_LIB) $(DESTDIR)$(PREFIX)/lib/
	ln -sf libcmdi_v2.so.$(VERSION) $(DESTDIR)$(PREFIX)/lib/libcmdi_v2.so.$(API_VER)
	ln -sf libcmdi_v2.so.$(API_VER) $(DESTDIR)$(PREFIX)/lib/libcmdi_v2.so
endif
	install -m 644 include/cmdi_v2.h include/cmdi_http.h $(DESTDIR)$(PREFIX)/include/
	install -m 644 $(BUILD)/cmdi_v2.pc $(BUILD)/cmdi_http.pc $(DESTDIR)$(PREFIX)/lib/pkgconfig/
	install -m 755 $(BUILD)/cmdi_v2 $(DESTDIR)$(PREFIX)/bin/
	install -m 755 $(BUILD)/cmdi_wafd $(DESTDIR)$(PREFIX)/bin/
	install -m 644 $(BLOB) $(DESTDIR)$(PREFIX)/share/cmdi_v2/
	install -m 644 rules/selftest.tsv $(DESTDIR)$(PREFIX)/share/cmdi_v2/

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/lib/libcmdi_v2.a $(DESTDIR)$(PREFIX)/lib/libcmdi_http.a \
	      $(DESTDIR)$(PREFIX)/lib/libcmdi_v2.dylib $(DESTDIR)$(PREFIX)/lib/libcmdi_v2.so* \
	      $(DESTDIR)$(PREFIX)/include/cmdi_v2.h $(DESTDIR)$(PREFIX)/include/cmdi_http.h \
	      $(DESTDIR)$(PREFIX)/lib/pkgconfig/cmdi_v2.pc $(DESTDIR)$(PREFIX)/lib/pkgconfig/cmdi_http.pc \
	      $(DESTDIR)$(PREFIX)/bin/cmdi_v2 $(DESTDIR)$(PREFIX)/bin/cmdi_wafd
	rm -rf $(DESTDIR)$(PREFIX)/share/cmdi_v2

clean:
	rm -rf $(BUILD)
