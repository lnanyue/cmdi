# 贡献指南

## 开发环境

- C11 编译器（gcc/clang）、make、python3；`python3 -m pip install lizard`（门禁用）
- Linux + clang 可跑 `make fuzz`（libFuzzer；Apple clang 不带 libFuzzer）
- 可选：cmake（`cmake -S . -B build-cmake && cmake --build && ctest`）

## 常用命令

```bash
make all      # 构建引擎库 + CLI（要求零警告）
make test     # selftest 61 条 + --info + demo 冒烟
make eval     # 刷新 results/（292 语料对照 + 35 对抗 + 90 困难正常）
make gate     # 质量门禁：CCN<=16 + 指标断言（CI 同款）
make asan     # ASan/UBSan：自测 + 全语料 + 30 万 fuzz
make exports  # 共享库导出符号 = 5
```

## 规则修改（规则即代码）

1. 编辑 `src/cmdi_rules_data.c`：表项用 `R()/RW()` 宏，**保持命令名字典序升序**（二分查表依赖）；评分配置在文件底部 `cmdi_cfg`。
2. `make test && make eval`：如有指标变化（命中/误报/延迟），在 PR 中说明理由并同步更新 `tools/metrics_gate.py` 的断言基线。
3. 新行为需补 `tests/selftest.tsv` 用例（6 列 TAB，`min/max` 为期望 score 区间）。
4. 文档（README §7、AUDIT/ROADMAP）与规则表同步。

## 代码约定

- C11；`-Wall -Wextra -Wshadow -Wconversion` 下**零警告**
- 全部函数圈复杂度 **CCN ≤ 16**（`make gate` 检查）
- 引擎热路径**零 malloc、无锁、无全局可变状态**；注释只保留必要说明（注释有滞后性，能不写就不写）

## 提交与 PR

- 提交信息用 conventional commits 前缀：`feat: / fix: / refactor: / build: / ci: / docs: / chore:`
- PR 必须通过 CI（三平台 build/test/eval/asan/exports/gate + fuzz）；CI 不过不合并
- 变更涉及检测语义或指标基线时，PR 描述需给出 `make eval` 前后对比
