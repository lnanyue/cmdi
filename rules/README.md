# rules/ — 规则源文件与二进制规则包

本目录是引擎之外独立维护的**规则数据**，与引擎二进制解耦：

| 文件 | 角色 | 维护方式 |
| :--- | :--- | :--- |
| `rules.yaml` | 规则源文件（YAML，437 条命令） | 人工维护 / 评审 |
| `cmdi_rules.blob` | 编译产物：Flat Binary Blob v3（19,088 B，`sha256=05a1cad7aba9e65b`） | `tools/rulec.py` 生成，**勿手改** |
| `selftest.tsv` | CLI `--selftest` 用例数据（61 条 eval 正例 + 7 条 blob 完整性） | 人工维护；运行期加载，不内嵌源码 |

## 1. 规则源格式（`rules.yaml`）

每条规则 4 个字段（YAML 列表项，`#` 开头为注释）：

```yaml
rules:
  - name: cat
    base: 45
    cat: read
    weights: {path: 3, var: 2}
```

- **name**：命令名，小写 ASCII（`[a-z0-9._%\[\]+-]`），≤63 字符，全表唯一；包含 `: [ %` 等 YAML 特殊字符时用引号包裹（如 `name: '['`）；`mkfs.*` 变体由引擎归一化到 `mkfs`。
- **base**：基础分 0–100。命令单元得分 = 基础分（无分隔符首命令按 1/4 折扣；整段输入即单条裸侦察命令 `id`/`whoami`/`uname`/`printenv` 且基础分 ≥ 60 时不折扣） + `weight_lut[最高参数档位]` + `adj[前命令类别][本命令类别]`。
- **cat**：类别（11 类，对应 blob 头部 16×16 邻接矩阵的 0..11 行/列）：

  | 名称 | 编号 | 含义 | 例 |
  | :--- | :--- | :--- | :--- |
  | `passthrough` | 1 | 透传（不覆盖前命令类别，防断链） | echo, printf, true, :, sleep |
  | `query` | 2 | 侦察/查询 | id, whoami, uname, ps, systeminfo |
  | `read` | 3 | 文件读取 | cat, type, head, tail, find, ls, grep |
  | `net` | 4 | 外联/传输 | curl, wget, nc, ssh, certutil(下载权重), iwr |
  | `interp` | 5 | 解释器 | sh/bash/zsh, python, perl, php, powershell, cmd, awk, sed, eval |
  | `decode` | 6 | 解码 | base64, xxd, openssl, gpg, certutil |
  | `write` | 7 | 写入/提权/服务/包管理 | cp, mv, chmod, chown, crontab, systemctl, reg, schtasks, apt, pip |
  | `exec` | 8 | 包装器/启动器（参数位可解包） | env, sudo, xargs, nohup, timeout, wmic, mshta, rundll32 |
  | `archive` | 9 | 归档 | tar, zip, gzip, 7z, rar |
  | `destroy` | 10 | 破坏 | rm, dd, mkfs, fdisk, format, del, vssadmin |
  | `env` | 11 | 环境/变量 | export, set, source, alias, trap |

- **weights**（可省略）：参数类型 → 档位（1/2/3）的 flow mapping，`-` 或省略表示无；同一命令每种类型只写一次。
  - 类型：`path` 敏感路径、`opt` 高危开关（`-c/-e/-d/-i/-r`、`--decode`、`/c`、`-rf`…）、`url` URL/IP、`var` 变量展开、`glob` 通配符、`plain` 普通词（一般省略）
  - 档位：1 = 15 分 / 2 = 45 分 / 3 = 80 分（由头部 `weight_lut[4]` 映射，取单元内**最高**档位，不累加）
  - 例：`cat` 的 `weights: {path: 3, var: 2}` → 敏感路径 80 分、变量展开 45 分；`curl` 的 `weights: {url: 2, opt: 2, var: 1}` → URL 45、开关 45、变量 15。

## 2. 编译

```bash
python3 tools/rulec.py                      # rules.yaml -> cmdi_rules.blob
python3 tools/rulec.py --check              # CI：blob 与 spec 不一致则退出码 1
python3 tools/rulec.py <spec.tsv> <out.blob>
```

编译器强校验：YAML 字段完整/无未知键、名称唯一/小写可打印 ASCII/≤63、基础分 0–100、类别与权重合法、**总数必须等于 437**（不足或超出会报出差额）、槽负载 ≤0.7。
schema 常量单一来源：`MAGIC` / `FORMAT_VERSION` / `FEAT_FLAGS` / 类别与参数类型编号直接解析自 `include/cmdi.h` 与 `src/cmdi_internal.h`（`rulec.py --check` 同时验证 C/Python 无漂移）。
评分配置在 `tools/rulec.py` 顶部：`WEIGHT_LUT`、`ADJ`（prev→cur 邻接加分）、`SYNTAX_PARAMS`（v3 语法评分配置，4 字节）会编译进规则包头；引擎只读取、不含硬编码规则。

## 3. 二进制规则包布局（与 `src/cmdi_internal.h` 一致，小端）

```
偏移 0      CmdiHeader (308 B)  struct "<12I4B256B"
  0x00 magic          0x32564D43 "CMV2"
  0x04 format_version 3（旧 v2 包按 VERSION 拒绝）
  0x08 flags          0
  0x0C rule_count     437
  0x10 total_size     19088（== 文件长度）
  0x14 checksum       0xb50f85a5：CRC32（整包，但本 4 字节按 0 计；IEEE，同 zlib.crc32）
  0x18 hash_mask      1023（槽数 1024，2^n）
  0x1C hash_off       312（8 字节对齐）
  0x20 str_off        16696
  0x24 str_size       2392（字符串池含 NUL 填充）
  0x28 feat_flags     0x3f（语法/方言特性位图 CMDI_FEAT_*：WIN_VAR/ANSI_DECODE/BASE64_ENC/VAR_SPLICE/VAR_CMD/KEYWORDS）
  0x2C syntax_params  0x0296196e（小端 4 字节：[110, 25, 150, 2] = 未知混淆命令分/重定向基础分/-enc 判定分/解码最大深度）
  0x30 weight_lut[4]  0,15,45,80
  0x34 adj_matrix[16][16]  prev 行 -> cur 列 加分（0 无关系）
偏移 312    CmdiSlot[1024] (16,384 B) 每条 16 B：<IIIHBB>
            hash(FNV-1a 32，0 为空槽) | str_off | arg_2bit(16×2bit) | str_len | base | cat
偏移 16696  String Pool (2,392 B)
偏移 19088  padding 0 B -> total 19088
```

## 4. 运行时校验顺序（`src/cmdi_ruleset.c`，失败即拒绝加载）

| 顺序 | 检查 | 错误码 |
| :--- | :--- | :--- |
| 1 | 长度 ≥ 头部且等于 `total_size` | `CMDI_ERR_SIZE` |
| 2 | `magic == 0x32564D43` | `CMDI_ERR_MAGIC` |
| 3 | `format_version == 3`、`flags == 0`、`feat_flags ⊆ CMDI_FEAT_ALL(0x3F)`、`syntax_params` 各字节在界内（obf≤200、redir_base≤200、encoded≤250、decode_depth≤4） | `CMDI_ERR_VERSION` / `LAYOUT` |
| 4 | 槽数 `hash_mask+1` 为 2 的幂、`rule_count` 不超槽数、槽表与字符串池不重叠且完整落在包内 | `CMDI_ERR_LAYOUT` |
| 5 | CRC32 匹配（覆盖全包，checksum 字段按 0） | `CMDI_ERR_CHECKSUM` |
| 6 | 非空槽数 == `rule_count`；每槽 `str_len∈[1,63]`、池内越界检查、名称为小写可打印 ASCII、`hash == FNV32(name)`、类别 <16 | `CMDI_ERR_CONTENT` |

`cmdi_ruleset_load_memory()` 先拷贝再校验（调用方缓冲可任意对齐并随后释放）；`cmdi_ruleset_load_file()` 读文件后走同一路径。自测 `--selftest` 覆盖 7 类损坏/正常用例：截断、尾字节翻转（CRC）、魔数、非法版本、旧版 v2（升级兼容拒绝）、槽表越界（非法 hash_mask）、正常副本。


## 5. `selftest.tsv` — CLI 自测用例数据（运行期加载）

测试用例与期望值不写在 C 源码里：`src/cmdi_cli.c` 只保留通用执行器（读 TSV → 调 `cmdi_eval`/加载器 → 断言），用例全部在本文件。默认从规则包同目录加载（或 `$CMDI_SELFTEST_TSV` 覆盖）。

6 列 TAB 分隔：`kind<TAB>name<TAB>value<TAB>min<TAB>max<TAB>note`

| kind | name | value | min/max |
| :--- | :--- | :--- | :--- |
| `eval` | 用例名（唯一） | payload（支持 `\n \t \r \\` 转义；其它反斜杠原样保留，如 `$'\x63'` 写作 `$'\\x63'`） | 期望 `score` 闭区间（0–300） |
| `blob` | 变异名：`truncated` / `bit-flip-tail` / `bad-magic` / `bad-version` / `old-version-v2` / `bad-hash-mask` / `pristine-copy` | 期望状态名：`OK` / `SIZE` / `CHECKSUM` / `MAGIC` / `VERSION` / `LAYOUT` 等 | 填 `-` |

- `kind=eval`：对已加载规则集执行 `cmdi_eval()`，`min ≤ score ≤ max` 即通过。
- `kind=blob`：对当前 blob 做确定性字节变异（截断/翻转/改版本/越界 hash_mask 等）后重走 `cmdi_ruleset_load_memory()`，状态必须等于期望码（fail-closed）。
- `python3 tools/rulec.py --check` 同时校验本文件：6 列、`kind` 合法、`name` 唯一、分数区间合法、变异名与状态名在白名单内、两类用例均非空。
