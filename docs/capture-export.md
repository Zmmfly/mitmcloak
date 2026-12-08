# 指纹与 ClientHello 抓包导出

本 fork 默认将实际观察到的客户端握手信息写入每条 HTTP flow。通过
**mitmweb → File → Save** 下载原生抓包文件时，指纹与 ClientHello 会一起保存，
不需要额外保存 `seen` 或 `presets` 目录。

## 安装和使用

在运行 mitmweb 的同一个 Python 环境中安装本 fork：

```bash
python -m pip install --upgrade 'git+https://github.com/Zmmfly/mitmcloak.git'
python -m mitmcloak install
mitmweb
```

客户端仍需按照 mitmproxy 的常规方式配置代理并信任其 CA。产生请求后，使用 Web
界面的 **File → Save** 下载。重新导入保存的原生文件时，已有记录会保留。
本功能不增加新的 Web 详情面板；数据保存在下载文件内。

`mitmcloak_capture` 默认为 `true`。需要停止记录新的指纹和 Hello 时：

```bash
mitmweb --set mitmcloak_capture=false
```

该选项不删除已经记录到 flow 中的数据，也不禁止将已有记录导出为 HAR。

## 两种导出格式

| 导出方式 | 数据位置 | 使用说明 |
| --- | --- | --- |
| Web 的 File → Save，或普通 `-w` 保存 | `flow.metadata["mitmcloak_capture"]` | mitmproxy 原生二进制 flow 格式，保留完整记录 |
| `save.har` 命令，或 `--set hardump=...` | `log.entries[i]._mitmcloak_capture` | HAR JSON 的自定义扩展字段，便于直接查看 |

标准 Web 的 File → Save 下载的是原生 flow 文件。修改文件后缀不会将它转换成 HAR。
如果希望同时输出 HAR，可这样启动，正常退出时写入运行代理的机器：

```bash
mitmweb --set hardump=./capture.har
```

也可在 mitmproxy/mitmweb 命令界面运行：

```text
save.har @all ./capture.har
```

这是代理端命令，文件写在代理所在机器，不是通过浏览器下载到本地。
已有原生抓包也可以转换；需保持本插件加载，才能附加 HAR 扩展字段：

```bash
mitmdump -nr ./flows --set hardump=./capture.har
```

## 记录结构

顶层字段：

| 字段 | 含义 |
| --- | --- |
| `schema_version` | 当前为 `1` |
| `direction` | `client_to_proxy`，表示客户端进入代理这一段 |
| `client_connection_id` | mitmproxy 客户端连接 ID，用于关联同一连接上的请求 |
| `transport` | `tcp` 或 `quic` |
| `client_hellos` | 当前连接由 `tls_clienthello` hook 交付的 Hello 记录列表 |
| `http2` | 实际观察到的 HTTP/2 开场数据；没有观察到时为 `null` |

每份 `client_hellos[i]` 包含：

| 字段 | 含义 |
| --- | --- |
| `captured_at` | Unix 秒级时间戳，含小数 |
| `raw_client_hello` | Base64 编码的 ClientHello，外层为 mitmproxy 合成的 TLS record |
| `raw_encoding` / `raw_format` | `base64` / `synthetic_tls_record` |
| `raw_length` | Base64 解码后的字节数 |
| `body_offset` | ClientHello body 在解码数据中的偏移，目前为 `9` |
| `handshake_type` / `handshake_length` | 握手消息类型 `1` 与 ClientHello body 长度 |
| `fingerprints.ja3` / `ja3_hash` | 保留扩展顺序的 JA3 原始字符串与 MD5 |
| `fingerprints.ja3n` / `ja3n_hash` | 仅将扩展列表排序后的 JA3N 与 MD5 |
| `fingerprints.ja4` / `ja4_r` | JA4 TLS 客户端指纹及其未哈希形式 |
| `fingerprints.inputs` | 版本、套件、扩展、群组、点格式、签名算法、ALPN、SNI 和 JA4 哈希输入 |

`inputs.cipher_suites` 和 `inputs.extensions` 保留实际观察到的顺序及 GREASE，
计算 JA3/JA3N/JA4 时按相应算法排除 GREASE。`alpn_hex` 保留 ALPN 的原始字节，
即使协议 ID 不是普通 ASCII 文本，也可复核 JA4 的计算。

`http2` 包含 SETTINGS 值及顺序、连接级 WINDOW_UPDATE、PRIORITY 依赖和权重、
首个 HEADERS 的伪头顺序，以及观察到的开场帧。`capture_complete` 明确表示是否
足以构造 Akamai 指纹：完整时提供 `akamai` 和 `akamai_hash`，不完整时它们为
`null`，原因见 `incomplete_reason`。没有观察到的字段不会用预设值补成“实测值”。

## 读取下载的原生文件

使用安装了 mitmproxy 的 Python 环境，将路径替换为下载文件的实际位置：

```python
import json
from mitmproxy.io import FlowReader

with open("./flows", "rb") as source:
    for flow in FlowReader(source).stream():
        capture = flow.metadata.get("mitmcloak_capture")
        if capture is not None:
            print(json.dumps({"flow_id": flow.id, "capture": capture},
                             ensure_ascii=False, indent=2))
```

HAR 可直接用 JSON 工具查看 `log.entries[*]._mitmcloak_capture`。
例如用 Python 还原第一份捕获到的 ClientHello：

```python
import base64
import json
from pathlib import Path

har = json.loads(Path("capture.har").read_text())
for entry in har["log"]["entries"]:
    capture = entry.get("_mitmcloak_capture", {})
    if not capture.get("client_hellos"):
        continue
    hello = capture["client_hellos"][0]
    wrapped = base64.b64decode(hello["raw_client_hello"])
    Path("clienthello.tls").write_bytes(wrapped)
    Path("clienthello.body").write_bytes(wrapped[hello["body_offset"]:])
    print(json.dumps(hello["fingerprints"], indent=2))
    break
```

## 记录范围

- **每连接独立。** 不按预设名或 catalogue 的 `stable_id` 去重。两次 Chromium
  握手的扩展顺序不同，会保留各自的 ClientHello 和 JA3；JA3N、JA4 仍可能相同。
- **每条请求自包含。** HTTP/2 同一连接的多个请求会各自携带快照，连接关闭后仍可
  导出。旁路、WebSocket 升级、请求过大或上游出错也保留已捕获的信息。
- **客户端一侧。** 这些是客户端进入代理时的观测，不是目标站点看到的上游指纹。
  httpcloak 的上游握手没有通过当前接口暴露原始 ServerHello，故不记录 ServerHello、
  JA3S 或 JA4S；也不宣称覆盖其他 JA4+ 指纹。
- **Hello 原文与合成外壳。** ClientHello body 来自实际报文；5 字节 TLS record
  头与 4 字节 handshake 头由 mitmproxy 包装。文件不是 PCAP，不含 TCP 分段和原始
  record 分片信息。当前 hook 交付的 Hello 以外的握手消息不会凭空补齐。
- **HTTP/2 可见性。** 仅根据已观察数据计算。开场数据没有完整首个 HEADERS、
  HEADERS 解码失败或达到记录上限时，会明确标记为不完整。
- **没有 HTTP flow 的连接。** 拒绝证书、握手后立即断开等情况可能不产生 HTTP 请求，
  不能出现在逐 HTTP flow 的 Web 下载中；仍可使用原有的
  `--set mitmcloak_catalogue_dir=./seen` 保存独立指纹档案。

## 算法依据

- [Salesforce JA3](https://github.com/salesforce/ja3#how-it-works)
- [curl_cffi 的 JA3N 说明](https://curl-cffi.readthedocs.io/en/latest/impersonate/customize.html)
- [FoxIO JA4 技术规范](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md)
- [HTTP/2 被动指纹论文](https://www.blackhat.com/docs/eu-17/materials/eu-17-Shuster-Passive-Fingerprinting-Of-HTTP2-Clients-wp.pdf)
