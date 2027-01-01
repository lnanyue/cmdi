# 市场级别与检测效果评估（V4.0.0，2027-01-01）

> **范围说明（V4.0.0，2027-01-01）**：本仓库按“只做引擎 + 规则即代码”收敛：已移除 HTTP 适配层（`waf/`）、检测服务（`service/`）与 HTTP 基准（`benchmark/`）；规则改为 C 表项直接编译进引擎（`src/cmdi_rules_data.c`），无 YAML/二进制规则包。以下涉及这些组件或旧规则包的内容为历史记录，当前仓库仅保留引擎库、CLI、`demo/`、自测用例与自建语料评测。

> 结论先行：**作为“命令注入专项、命令串级”的检测内核，自建 292 语料上 TPR 100%（170/170）/ FPR 0.0%、困难正常样本 90 条零误报、35 条语法对抗全命中；BlazeHTTP 全量 33,877 文件阈值 60 白样本误报 0/33,219、命令注入子集 41/41=100%；HTTP 取参/解码由 WAF 适配层（`waf/cmdi_http.c`→`libcmdi_http.a`）承担，引擎库 `libcmdi` 只做命令串检查。放到通用 WAF 市场，它是“可嵌入的检测组件 / L4 入口”，不是整机商用 WAF 级，也不能据此宣称已全面超过长亭/深信服。**

## 12. V3.4 复核（2026-12-26，边界收敛 + 语义补盲）

- **职责边界**：HTTP 上下文层自引擎库移出至 `waf/cmdi_http.c`（独立 `libcmdi_http.a`，声明在 `include/cmdi_http.h`）；`libcmdi` 只含 parser+engine+ruleset（共享库导出 9 个核心 API，无 HTTP 依赖），版本 3.4.0（API 4）。WAF 框架可替换 HTTP 解析器后直接调用 `cmdi_eval`。
- **语义补盲**：规则表外命令 + 已执行上下文 + 干净系统敏感路径 100 分（`/tmp` 等可写路径或可执行扩展名 URL 65 分；孤立首命令 50 分仅告警）；`-c/-e` 脚本参数递归；`printf '\NNN'`/`echo -e "\xHH"` 等运行期转义构造还原后递归（`ESCAPE_DECODED_COMMAND`）；解释器 here-string/heredoc 体按脚本递归，非解释器 heredoc 数据体不再误当命令（修复原 heredoc 边界缺陷）。
- **指标**：自建 292 语料 TPR 167/170、FPR 0/122、困难正常 0/90、语法对抗 35/35 全部保持；BlazeHTTP 阈值 60 白样本误报 **0/33,219**（阈值 40 的 109 条不变）、黑样本 46/658、命令注入子集 **41/41=100%**；自测 38+7、服务集成 15 项、ASan/UBSan + 30 万 fuzz + 10 万 HTTP fuzz 全通过；单条求值约 0.5 µs（宿主机负载波动下实测 0.44–0.55 µs，仍低于 1 µs 预算）。
- **范围说明**：参考服务 `cmdi_wafd` 仅作集成示例/测试夹具，不作为产品化目标（不做 TLS、管理鉴权、集群/HA、灰度旁路与配置编排）。
- **取舍（如实记录）**：未知命令仅带普通 URL 不单独计分（CSP/文档/Markdown 中过于常见，曾致白样本 97 条误报，已收敛为 0）；heredoc 仅处理重定向目标位于行尾的形态；整机商用差距仍在全攻击品类、控制台/集群与真实流量阈值校准（§6）。

## 13. V3.5 流式语义事实层复核（2026-12-27）

- 新增“流式语义事实层”（零 AST、零 malloc）：命令级 `CMD_CAPS` + 实参 `FACT_*` 位图协同评分（外联下载 + 落地临时/系统路径）、栈上 8 槽变量常量表（`$NAME` 常量传播还原命令名/敏感实参）、管道字面量传递（`echo/printf` → `base64 -d` → 解释器脚本递归）。
- 指标：自建 292 语料 TPR **168/170 = 98.8%**（+1）、FPR **0/122**、困难正常 **0/90**、语法对抗 **35/35**；BlazeHTTP 全量 33,877 文件 0 error，阈值 60 白样本误报 **0/33,219**、阈值 40 109（不变）、黑样本 46/658、命令注入子集 **41/41 = 100%**；自测 53+7、服务 15 项、ASan/UBSan + 30 万 + 10 万 HTTP fuzz 通过；单条求值约 **0.40–0.50 µs**（≤1 µs 预算）；版本 3.5.0（API 4、blob v3 不变）。
- 与路线图差距（如实记录）：仍是“语法感知 + 规则表打分 + 语义事实补充”，规则表未完全降为“能力标签校验源”；未建显式 AST/控制流；真实业务流量、CTStack 公开绕过集的第三方校准与影子/灰度模式未做。

## 14. V3.5.1 缺陷 1–3 修复复核（2027-01-01）

- **修复内容**：① 整段输入即单条裸侦察命令（`id`/`whoami`/`uname`/`printenv`，`base ≥ 60`）不再施加独立折扣（裸 `id` 60、`whoami` 85；`js`/`sh`/`ps` 等仍折扣以防 JSON 配置值误报）；② 精确目录 `/tmp`、`/var/tmp`、`/dev/shm`（无尾斜杠）归为 `ARG_PATH_TMP`，目录本身 1 档、子路径 2 档，`wget/curl ... -P|-o /tmp` 触发下载落地协同 110（`shell.sh` 125）；③ 管道字面量解码链扩至 `base64` 选项簇、`xxd -r`（hex 解码，`CMDI_SYN_HEX_DECODE` bit 11）、`openssl enc -d -base64`/`openssl base64 -d`、解释器内联 `-c` 脚本读 stdin 解码（python/perl/node/ruby/php），`printf` 格式串（`%s`/`%b`/回绕）与 `echo -ne` 选项簇渲染，新增 `unescape_simple()`。
- **指标**：自建 292 语料 TPR **170/170 = 100%**（原 168/170，`standalone` 11/11）、FPR **0/122**、困难正常 **0/90**、语法对抗 **35/35**；BlazeHTTP 全量 33,877 文件 0 error，阈值 60 白样本误报 **0/33,219**、阈值 50 99、阈值 40 109（均不变）、黑样本 46→**47/658**、命令注入子集 **41/41 = 100%**；自测 61+7、服务 15 项、ASan/UBSan + 30 万 + 10 万 HTTP fuzz 通过；单条求值约 **0.45 µs**；版本 3.5.1（API 4、blob v3 不变）。
- **固有限制（如实记录）**：裸 `curl/wget <url>`（无落地路径）仍 58 分，需 WAF 层参数名/上下文策略补足；`certutil -decode` 为文件入参而非 stdin 管道，不在字面量传递模型内；管道字面量仅在有界 `CMDI_WBUF`（512 B）内传递，超长载荷截断。

## 15. V3.5.2 可维护性治理复核（2027-01-01）

- **改动**：仅代码结构治理（圈复杂度 ≤16、复用收敛），不改规则包与评分语义；版本 3.5.2（API 4、blob v3 437 条不变）。
- **复杂度**：全仓 405 个 C 函数 `CCN>16` 由 37 个降为 **0 个**（均值 6.45，最高 16）；解析器改 256 项函数指针表分派，服务/压测/CLI/解码器按阶段拆纯函数并共用助手。
- **指标（不变）**：自建 292 语料 TPR **170/170 = 100%**、FPR **0/122**、困难正常 0/90、语法对抗 35/35；BlazeHTTP 全量 33,877 文件 0 error，th60 白样本误报 **0/33,219**、th50 99、th40 109、黑样本 47/658、命令注入子集 **41/41**；单条求值 ~450 ns；ASan/UBSan + 30 万 → 10 万 HTTP fuzz 通过。
- **副作用**：回归中发现并修复 `!` 字符（非 `!VAR!`）在查表词法下未推进位置导致的死循环。

## 16. V3.6.0 仓库收敛为纯引擎（2027-01-01）

- **范围**：按“只做引擎”移除 `waf/`（HTTP 适配层）、`service/`（`cmdi_wafd`）、`benchmark/`（BlazeHTTP 运行器/压测）及 `include/cmdi_http.h`、`tools/test_service.py`；CLI 移除 `--http`/`--fuzz-http`，Makefile 去掉 HTTP 库/服务/压测目标并新增 `make demo`；新增 `demo/cmdi_demo.c`（内置用例/交互/单条/批量，仅依赖公共 API）。
- **不变**：引擎源码与检测语义、`cmdi.h` 公共 API（API 4）、规则包（v3，437 条 / 19,088 B / `checksum=0xb50f85a5`）均不变；共享库仍导出 9 个 `CMDI_API` 符号；版本 3.6.0。
- **验证**：`make all` 零警告；`make test`（rulec --check + selftest 61+7 + demo 冒烟）通过；`make eval` TPR 170/170、FPR 0/122、adv 35/35、hard 0/90；`make asan`（30 万 fuzz）通过；`make example`/`make demo` 通过；`src demo examples` 279 个函数 CCN ≤16（均值 6.52）。历史 BlazeHTTP 数据保留为当时记录，不再随仓库复现。

## 17. V4.0.0 规则即代码（2027-01-01）

- **改动**：437 条规则表与评分配置由 YAML 编译出的二进制规则包改为 C 表项（`src/cmdi_rules_data.c`）直接编译进引擎；删除运行期加载器 `src/cmdi_ruleset.c`、`rules/`（YAML/blob/README）与 `tools/rulec.py`；公共 API 收敛为 5 个符号（`cmdi_eval(input,len,out)` / `cmdi_info` / `cmdi_level_name` / `cmdi_version` / `cmdi_api_version`），API 版本 5。
- **不变**：检测语义与规则内容逐条等价；自测迁移至 `tests/selftest.tsv`（61 条 eval，移除 7 条 blob 完整性用例）。
- **验证**：`make all` 零警告；`make test`（selftest 61 + `--info` + demo 冒烟）通过；`make eval` TPR **170/170**、FPR **0/122**、adv **35/35**、hard **0/90**、~472 ns/eval；`make asan`（30 万 fuzz）通过；`make example`/`make demo`/`make install` 通过；规则表 437×24 B=10,488 B；`src demo examples` 258 个函数 CCN ≤16（均值 6.48）；共享库导出 5 符号。
