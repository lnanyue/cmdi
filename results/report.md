# 评测结果（自动生成：tools/eval.py）

语料：`corpus/corpus.tsv`，共 292 条（恶意 170 / 正常 122），
输入为**参数值形态**的原始片段（未做 URL 解码，按引擎契约由上层解码后传入）。判定阈值：score ≥ 60（MEDIUM 及以上）。

## 1. 总体指标（原版 baseline vs 修复版 fixed）

| 阈值 score≥ | baseline TPR | baseline FPR |
| :--- | :--- | :--- |
| 40 | 83/170 (48.8%) | 7/122 (5.7%) |
| 60 | 69/170 (40.6%) | 4/122 (3.3%) |
| 80 | 69/170 (40.6%) | 4/122 (3.3%) |
| 100 | 44/170 (25.9%) | 3/122 (2.5%) |
| 120 | 37/170 (21.8%) | 0/122 (0.0%) |

| 阈值 score≥ | fixed V3 TPR | fixed V3 FPR |
| :--- | :--- | :--- |
| 40 | 170/170 (100.0%) | 8/122 (6.6%) |
| 60 | 170/170 (100.0%) | 0/122 (0.0%) |
| 80 | 147/170 (86.5%) | 0/122 (0.0%) |
| 100 | 112/170 (65.9%) | 0/122 (0.0%) |
| 120 | 90/170 (52.9%) | 0/122 (0.0%) |

- 关键点（阈值 60）：baseline 命中 69/170（40.6%），误报 4/122（3.3%）；
  修复版命中 170/170（100.0%），误报 0/122（0.0%）。
- 基线在 292 条中有 1 条**解析器死循环**（1s 超时被强杀，按未命中计）：

| 用例类型 | 输入长度 | 基线 score |
| :--- | :--- | :--- |
| padded | 5017 | 0 |

## 2. 分技术族召回率（阈值 60）

| 技术族 | baseline | fixed V3 |
| :--- | :--- | :--- |
| ansi_c | 3/4 (75%) | 4/4 (100%) |
| brace | 0/2 (0%) | 2/2 (100%) |
| chain | 5/5 (100%) | 5/5 (100%) |
| cmd_sub | 9/13 (69%) | 13/13 (100%) |
| decode | 5/5 (100%) | 5/5 (100%) |
| destroy | 0/12 (0%) | 12/12 (100%) |
| escape | 2/4 (50%) | 4/4 (100%) |
| extra | 3/4 (75%) | 4/4 (100%) |
| ifs | 4/5 (80%) | 5/5 (100%) |
| interp | 0/8 (0%) | 8/8 (100%) |
| line_cont | 2/3 (67%) | 3/3 (100%) |
| nested_script | 2/7 (29%) | 7/7 (100%) |
| net | 5/12 (42%) | 12/12 (100%) |
| obf_unknown | 2/2 (100%) | 2/2 (100%) |
| padded | 1/4 (25%) | 4/4 (100%) |
| path | 3/5 (60%) | 5/5 (100%) |
| quote_split | 6/6 (100%) | 6/6 (100%) |
| redirect | 1/7 (14%) | 7/7 (100%) |
| sep | 9/16 (56%) | 16/16 (100%) |
| standalone | 2/11 (18%) | 11/11 (100%) |
| var | 3/3 (100%) | 3/3 (100%) |
| win | 2/20 (10%) | 20/20 (100%) |
| wrapper | 0/12 (0%) | 12/12 (100%) |

## 3. 修复版残余漏报（0 条）

| 类型 | 载荷 | score | reason |
| :--- | :--- | :--- | :--- |
| - | - | - | - |

说明：`standalone` 分组是参数值**整体等于一条命令**且无任何分隔符/参数高危档位。规则对无分隔符首命令做 `base/4` 折扣
（用于压低“sudo apt-get update”这类正常命令示例文本的误报）；V3.5.1 起，整段输入就是单条裸侦察命令
（`id` / `whoami` / `uname` / `printenv`，基础分 ≥ 60）时不再折扣：裸 `id`=60、`whoami`=85 均可命中，
其余同形 token（`js` / `sh` / `ps` 等同时是语言名或配置缩写的命令）仍保留折扣以免 JSON 配置值误报；
`curl/wget <url>` 裸命令为 58 分（距阈值 2 分，需上层参数名/上下文策略补足）。带分隔符（`; whoami`=85、`; id`=60）均正常命中。

## 4. 修复版误报（0 条）

| 类型 | 载荷 | score | reason | matched_cmd |
| :--- | :--- | :--- | :--- | :--- |
| - | - | - | - | - |

说明：V3 经“`/etc` 元数据路径（hosts/hostname/resolv.conf/os-release 等）不计敏感路径档位”后，原唯一误报 `sudo cat /etc/hosts` 降为 LOW（45 分，低于阈值 60，仍记录特征）。读取凭据/持久化文件（`/etc/passwd`、`/etc/shadow`、`/etc/cron.d/` 等）仍按敏感路径计 80 分档。

## 5. 基线误报（阈值 60，共 4 条）

| 类型 | 载荷 | score | 触发命令 |
| :--- | :--- | :--- | :--- |
| doc_cmd | `The `cat` command prints file contents` | 80 | - |
| sql | `INSERT INTO logs (msg) VALUES ('user login ok');` | 110 | - |
| code | `print("hello, world!")` | 110 | - |
| misc | `C:\\temp\\new; D:\\data` | 110 | - |

## 6. 语法/方言对抗集（Stage A，35 条全恶意）

`corpus/syntax_adv.tsv`：复合语句保留字（if/for/while/until/case/function/`{ }`）、赋值前缀、子壳、管道、
ANSI-C 八进制与 `$'...'`、变量拼接（`c${x}at`）、cmd 方言（`%COMSPEC%`、`%VAR:~i,j%`、`!VAR!`、`for /f`、`^` 转义）、
PowerShell/编码载荷（`-enc`/`-EncodedCommand` base64→UTF-16LE 递归）等。阈值 score ≥ 60：

- 命中 **35/35**（TSR **100.0%**）；未命中：无

## 7. 困难正常样本集（hard benign，90 条）

`corpus/benign_hard.tsv`：JS/TS/Python/Java/Go 代码片段、SQL、JSON/YAML/环境变量、URL/邮箱、自然语言、日志/UA/HTTP 头、HTML、中文文本、常见文档命令与编码串，全部 label=0。阈值 score ≥ 60：

- 误报 **0/90**（FPR **0.0%**）
  - 误报明细：无

## 8. 性能与内存

- 规则包为独立文件 `rules/cmdi_rules.blob`（运行期加载并校验），构建库不含规则数据：

```
blob=/Users/ming/Workbuddy/2026-12-26-19-36-36/cmdi/rules/cmdi_rules.blob
format_version=3 rules=437 slots=1024 (load=0.427)
blob_size=19088 bytes (18.64 KiB) checksum=0xb50f85a5
layout: header=308B slot_table=16384B string_pool=2392B pad=0B
```

- 延迟基准（300,000 次评估，语料混合长度）：
  - fixed V3  ：`payloads=292 iters=300000 total=135.081 ms  avg=450.3 ns/eval  sink=20323297`（450.3 ns/eval）
  - baseline ：`payloads=290 iters=300000 total=28.874 ms  avg=96.2 ns/eval  sink=9802522`（96.2 ns/eval，已排除会死循环的超长 Token 样本）
  - 说明：baseline 内置规则仅 7 条、哈希槽 64；fixed 为 437 条规则、1024 槽，仍为常数时间查表。
