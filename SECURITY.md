# 安全策略

## 报告漏洞

**不要在公开 issue 中提交可利用的漏洞。** 请通过 GitHub 私密渠道报告：仓库页 **Security → Report a vulnerability**（私密安全公告）。

报告请包含：受影响版本（`cmdi --version`）、复现输入、预期/实际行为、ASan/崩溃日志（如有）。

## 响应承诺

- **7 天内**确认收到并给出初步评估
- **30 天内**修复或提供缓解措施；确认后会在下一个 patch 版本发布

## 支持版本

| 版本 | 支持 |
| :--- | :--- |
| 4.0.x | ✅ |
| < 4.0 | ❌ |

## 范围

- **属于**：`libcmdi`（parser/engine/classify/decode/rules）、`cmdi` CLI、`cmdi_demo`；重点是解析器崩溃/死循环/越界、误判导致调用方放行高危 payload、规则表被构造输入绕过。
- **不属于**：调用方的协议解析、取参、归一化解码与阈值策略（见 README §6 边界契约）；构造出的"上层误用"请在使用方项目内报告。

## 当前缓解

- CI 三平台 ASan/UBSan + 全语料 + 30 万 fuzz；libFuzzer 覆盖率 fuzz（每次 push 60s，夜间 900s）
- `make gate` 锁定召回/误报/延迟指标；`make exports` 锁定 ABI 面（5 个符号）
