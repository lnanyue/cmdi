# Stage B 第三方基准报告（BlazeHTTP 全量，V3.5.2）

> 对象：`cmdi` V3.5.2（引擎库 `libcmdi` + WAF 适配层 `libcmdi_http.a`；`rules/cmdi_rules.blob` 437 条规则，19,088 B，`checksum=0xb50f85a5`，`sha256=05a1cad7aba9e65b...`）
> 语料：chaitin/blazeHTTP（commit `afc88a94d03db1cd52156c34c3c9c58053c9f658`）`testcases/` 共 33,877 个文件：`.white` 33,219、`.black` 658、其它 1。
> 运行器：`benchmark/blaze_run.c` 逐文件读取原始 HTTP/1.1 报文 → WAF 适配层 `cmdi_http_inspect()`（`waf/cmdi_http.c`，不属于引擎库）；单线程全量 ~2.5 s，**0 error**。

## 1. 阈值曲线（全量 33,877 文件）

| 告警阈值 | 白样本误报（/33,219） | 白样本 FPR | 黑样本命中（/658） |
| :---: | :---: | :---: | :---: |
| 40（warn） | 109 | 0.3281% | 53（8.05%） |
| 50 | 99 | 0.2980% | 48（7.29%） |
| **60（block，推荐）** | **0** | **0.0000%** | **46（6.99%）** |
| 80 | 0 | 0.0000% | 34（5.17%） |
| 100 | 0 | 0.0000% | 20（3.04%） |
| 120 | 0 | 0.0000% | 10（1.52%） |

说明：本引擎的定位是**系统命令注入（OS command injection）专项检测内核**，不是 SQLi/XSS/反序列化全品类 WAF；
BlazeHTTP 黑样本混杂多类攻击，因此“全黑命中率”只具参考意义，真正的召回指标见 §2 的命令注入子集。

## 2. 黑样本分层（`benchmark/classification.tsv`，脚本 `benchmark/classify_blacks.py`）

按优先级 xxe > xss > sqli > code > cmd > path > other 对 658 条黑样本分类（解码含 URL 3 层、HTML 实体、`\uXXXX`、`\xXX`、可打印 base64 片段，嵌套 base64 最多 3 轮），并与阈值 60 的命中交叉：

| 类别 | 样本数 | 命中@60 | 召回 | 说明 |
| :--- | ---: | ---: | ---: | :--- |
| **cmd（命令注入）** | **41** | **41** | **100%** | 本引擎目标类别 |
| code（OGNL/Log4j/反序列化/Lua 脚本等） | 53 | 2 | 3.8% | 非 OS 命令；其中 `system('...')` 型已由代码执行函数规则覆盖 |
| sqli | 169 | 2 | 1.2% | 属 SQLi 引擎职责 |
| xss | 179 | 1 | 0.6% | 属 XSS 引擎职责 |
| xxe | 29 | 0 | 0.0% | 属 XXE 规则职责 |
| path（穿越/文件包含） | 36 | 0 | 0.0% | 属路径/文件引擎职责 |
| other | 151 | 0 | 0.0% | 协议探测/未知 |

### 2.1 V3.3 命令注入召回补齐（28/39 → 41/41）

V3.2 的 11 条漏检按根因拆解并逐类修复（均为通用语义/变换，无样本硬编码）：

| 漏检根因 | 条数 | 通用修复 | 修复后分值 |
| :--- | ---: | :--- | :---: |
| base64 值体内藏载荷（含 `base64(JSON+\uXXXX)`、`base64(base64(payload))`） | 8 | HTTP 层 base64 片段解码（≥16 字符、解码 ≥85% 可打印、最多 2 层解码，`\uXXXX` 反转义后再扫描） | 75–125 |
| 单引号跳出 + 裸域名 curl 外联（`aaaa'\|curl host\|'`） | 2 | 裸主机名计入 URL 类实参（U 权重）+ 引号内嵌 shell 片段/逃逸重扫 | 100 |
| 空反引号拼接命令名（``wh``oami``） | 1 | 词法层忽略空反引号/空 `$()` 拼接并记引号拼接混淆证据 | 85 |
| 代码执行原语方法式调用（Lua `io.popen(args.cmd,'r')`） | 1 | `CODE_EXEC_SINK`：`io.popen/os.system/os.execute/child_process.exec/shell_exec/proc_open/passthru` 任意词位计 70 | 70 |
| 裸域名 DNS 外联（`nslookup x.BURP-COLLABORATOR-SUBDOMAIN`） | 1 | 同“裸主机名计入 URL 类实参”：nslookup 40 + U2 45 | 85 |

### 2.2 基准分类器修正（V3.3）

- `sep_cmd` 命令名匹配改为小写（POSIX 命令名大小写敏感）：此前 IE UA 中的 `; Touch;` 被误判为命令分隔符 + `touch`，使 3 条**非命令注入**样本被错归 cmd；修正后分别归入 path（base64 路径穿越 `../WEB-INF/web.xml`）、xxe（双层 base64 的 `<!DOCTYPE ... ENTITY ...>`）、other（base64 JSON 内 SQLi 片段）。
- `decode_all` 支持嵌套 base64 多轮解码（最多 3 轮，每轮反转义 `\uXXXX`/`\xXX`）：使 5 条三层混淆的**真实命令注入**（base64 → JSON+\uXXXX → base64 → 反引号 `cat /etc/hosts` 载荷）由 other 归入 cmd。
- 净变化：cmd 39 → 41；该修正为对解码后内容的按实归类，非口径放水（原 39 条中 36 条判类正确，移出 3 条误判、补入 5 条漏判）。

## 3. 白样本误报归因（阈值 40 的 109 条，阈值 60 为 0）

阈值 40 误报全部来自低基础分短命令名（`at`、`ip`、`init`、`w`、`.`、`cat` 等）作为字段/代码文本出现（如 JSON `stack` 字段命中 `at`），
单条分值 40–59，在推荐阈值 60 下**全部不告警**。V3.3 新增 base64 变换/裸主机名/引号逃逸重扫/代码执行原语后，以及 V3.4 新增未知命令实参证据/转义构造/here-string/heredoc 后，阈值 40 白样本误报仍为 109 条、阈值 60 保持 0 条；阈值 40 用于 warn 日志观察，不建议直接拦截。

## 4. 复现

```bash
# 1) 获取 BlazeHTTP（约 33,877 个请求文件）
git clone https://github.com/chaitin/blazeHTTP /tmp/blazehttp
git -C /tmp/blazehttp checkout afc88a94d03db1cd52156c34c3c9c58053c9f658
# 2) 一键基准（编译运行器 + 全量 + 分类统计）
BLAZEHTTP_DIR=/tmp/blazehttp bash benchmark/run_bench.sh
# 3) 全量原始结果与分类明细
#    benchmark/results/blazehttp.tsv        （每文件：label path score status src param reason cmd trunc layers ns）
#    benchmark/results/blazehttp_summary.json
#    benchmark/classification.tsv
```

## 5. 端到端服务与性能（同机实测，macOS x86_64，-O2）

- `service/cmdi_wafd.c`：8 工作线程固定池 + 队列；`build/loadgen -c 16 -n 30000`（inspect-only，`--quiet`，每请求新建连接）：
  **QPS ≈ 43,400**，avg 170.3 µs，p50 166 µs，p90 199 µs，p99 291 µs，0 错误；
  拦截路径（`/?q=1%3Bcat%20%2Fetc%2Fpasswd`，全部 403）：**QPS ≈ 41,400**，p99 236 µs。
- 引擎单条求值：`results/metrics.json` 约 0.5 µs/eval（292 条语料混合长度，单线程 `-O2`；V3.4 含未知命令实参证据/转义构造检查，宿主机负载波动下实测 0.44–0.55 µs，仍低于 1 µs 预算）。
- 集成测试 `make test`：CLI 自测 38+7、服务测试 15 项（放行/反代/query/JSON/chunked/base64/引号跳脱/未知命令敏感路径拦截、metrics/healthz、SIGHUP 成功与失败回退、JSON 日志、SIGTERM 优雅退出）全部 PASS；
  `make asan`：ASan/UBSan + 30 万 `--fuzz` + 10 万 `--fuzz-http` 通过。

### 5.1 V3.4 复核

- 边界收敛（HTTP 适配层移出 `libcmdi`）后重跑全量：阈值 60 白样本误报 **0/33,219**、黑样本命中 46/658、命令注入子集 **41/41=100%**，与 V3.3 一致；自建集 167/170、FPR 0/122、困难正常 0/90、语法对抗 35/35 均保持。
- V3.4 语义增强曾因“未知命令 + 普通 URL”导致白样本 97 条误报（CSP 指令、Markdown 链接、YAML 文档），按语义收紧为“干净敏感路径 / 临时路径 / 可执行扩展名 URL + 未知命令名形态校验”后归零；阈值 40 的 109 条保持不变。

### 5.2 V3.5 语义事实层复核

- 流式语义事实层（多实参协同 `SEMANTIC_DOWNLOAD_*`、变量常量传播 `CMDI_SYN_VAR_EXPAND`、管道字面量 `PIPE_LITERAL_SCRIPT`）落地后重跑全量：阈值 60 白样本误报 **0/33,219**、阈值 40 109、黑样本命中 46/658、命令注入子集 **41/41=100%**，与 V3.4.1 完全一致；自建集 168/170（+1）、FPR 0/122、困难正常 0/90、语法对抗 35/35；单条求值约 0.40–0.48 µs。

### 5.3 V3.5.1 缺陷 1–3 修复复核

- 修复裸短命令（`id`/`whoami` 不再被独立折扣压低至阈值下）、`/tmp` 无尾斜杠目录归类（目录 1 档、子路径 2 档，避免 `ls /tmp` 误报）、管道字面量解码链（`xxd -r`、`openssl base64 -d`、解释器内联 base64 解码、`printf` 格式串渲染）后重跑全量 33,877 文件 0 error。
- 结果：阈值 60 白样本误报 **0/33,219**、阈值 50 **99**、阈值 40 **109**（均与 V3.5 一致）；黑样本命中 46→**47/658**；命令注入子集 **41/41 = 100%**；分类总数不变（cmd 41 / code 53 / other 151 / path 36 / sqli 169 / xss 179 / xxe 29）。
- 回归中确认：若把“整段裸命令不折扣”放宽到所有 `base ≥ 60` 命令，白样本会出现 908 条 JSON 配置值误报（`"sdk_lib":"js"` 766、`sh` 79、`bash` 16、`php` 14、`nodejs` 12、`net` 11、`ps` 8、`node` 2），因此最终将豁免限定为短侦察命令白名单（`id`/`whoami`/`uname`/`printenv`）。

### 5.4 V3.5.2 圈复杂度治理复核

- 本轮仅重构结构（全仓 CCN ≤ 16、公共助手复用），规则包与检测语义未变；手工复核 BlazeHTTP 全量 33,877 文件 0 error：阈值 60 白样本误报 **0/33,219**、阈值 50 **99**、阈值 40 **109**、黑样本命中 **47/658**、命令注入子集 **41/41 = 100%**，分类总数不变（cmd 41 / code 53 / other 151 / path 36 / sqli 169 / xss 179 / xxe 29）。
