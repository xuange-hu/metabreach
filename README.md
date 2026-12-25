# metabreach


[![ci](https://github.com/xuange-hu/metabreach/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/metabreach/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/metabreach/releases/tag/v1)

**deny list 写死了 169.254.169.254，攻击者用十进制/十六进制/IPv6 映射地址照样摸到云元数据。metabreach 把编码后的地址还原，判断它是否等价于被禁的元数据 host。** 零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd metabreach
python -m pip install "metabreach @ git+https://github.com/xuange-hu/metabreach@v1"
python -m metabreach --targets config/targets.txt
python -m metabreach --targets config/targets.txt --format json
python -m metabreach --targets config/targets.txt --fail-on critical
```

第一条命令输出：

```text
metabreach report
  scanned   : 4
  findings  : 3
  [critical] MB001 targets.txt:2 decimal-encoded metadata IP
             evidence: target http://2852039166/
  [high    ] MB002 targets.txt:3 hex or octal IP encoding
             evidence: target http://0xa9.0xfe.0xa9.0xfe/
  [high    ] MB003 targets.txt:4 IPv6-mapped loopback/metadata
             evidence: target http://[::ffff:169.254.169.254]/
```

## 规则表

| ID | 严重度 | 判据 |
|---|---|---|
| MB001 | critical | link-local metadata IP written as a decimal integer |
| MB002 | high | IP address written in hex/octal to evade literal deny lists |
| MB003 | high | IPv4-mapped IPv6 address resolving to loopback or metadata |
| MB004 | high | well-known metadata hostname reachable |

## 设计要点

- Each target host is normalized to a canonical IPv4 form before comparison with deny entries.
- Decimal (2852039166), hex (0xa9.0xfe...) and mixed encodings are decoded with explicit integer bounds.
- IPv4-mapped IPv6 (::ffff:a9fe:a9fe) is unwrapped to its IPv4 form; recursion is bounded.
- Normalization failures are surfaced as errors rather than silently treated as safe.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- text/json 只消费同一个 Report，格式化阶段禁止二次筛选。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 热点交叉

2026-12 CVE-2026-149781（force_download allow-local 关闭内网阻断）+ eyeon.ai CVE-2026-147797（classifyIp SSRF via hex IPv4-mapped IPv6 to loopback/metadata）。与 schemeshift 的 scheme 形状不同：这里做地址等价归一。

## 许可

MIT — xuange-hu
