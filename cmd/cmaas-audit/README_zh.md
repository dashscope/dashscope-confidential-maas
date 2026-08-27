# CMaaS 审计工具

> English version: [README.md](README.md)

`cmaas-audit` 用于对 CMaaS 客户端保存的本地透明度报告进行离线安全验证与审计。客户可以使用该工具确认一次机密推理请求是否连接到经过验证的 TEE 环境，TEE 环境是否绑定了本次会话使用的服务端公钥，以及该环境运行的软件度量值是否来自透明日志中发布的制品基准值。

客户端在密钥协商和推理请求过程中已经完成必要的在线安全验证，并将相关证明材料写入本地审计材料。`cmaas-audit` 面向事后审计场景，基于这些本地材料重新执行可复验的检查，并展示验证链路和结果。它不替代请求过程中的在线验证，也不需要重新发起推理请求。

## 构建

```bash
# 在代码库根目录执行
make cmaas-audit
```

## 审计材料

`cmaas-audit` 使用以下本地审计材料：

- 本地透明度报告：CMaaS 客户端 SDK 生成的 JSONL 文件。每一行对应一次请求，使用 `--request-id` 选择需要审计的记录。报告记录保存证明材料 ID 和本次会话绑定字段；可复用的 TEE 证明材料保存在同目录下的 `attestation-materials/`，审计工具会自动加载。

下文使用 `examples/reports.jsonl` 以及示例请求 ID `d0e30a62-68ee-92fd-9b5b-00646ec26f02` 进行演示。

## 验证 TEE 证明

可使用 `attestation verify` 命令从本地透明度报告中选择某个请求进行验证：

```bash
cmaas-audit attestation verify \
  --report examples/reports.jsonl \
  --request-id d0e30a62-68ee-92fd-9b5b-00646ec26f02
```

该命令会验证以下内容：

- 重新验证 TDX quote 的真实性和有效性。
- 检查 TDX 调试模式是否关闭。
- 重新计算并检查 TDX quote `reportdata` 与本次会话使用的 `server_public_key` 是否匹配。
- 重新执行事件日志重放（eventlog replay），检查得到的 RTMR 是否与 quote 中的 RTMR 一致。
- 复核发布清单中记录的 TEE 度量值是否与 TEE 证明数据一致。

验证通过时，工具会先展示每个检查项，再在最后给出总体验证结果：

```text
Request ID: d0e30a62-68ee-92fd-9b5b-00646ec26f02
TEE type: TDX
Checks:
[*] TDX quote verify: PASS
  verifier: tdx_quote_verifier
  qv result: 0x0
  debug enabled: false
[*] Report data binding check: PASS
  binding: quote.reportdata == hex(sha256(server_public_key))
  computed server public key hash: b76070...
  quote reportdata: b76070...
[*] Eventlog replay verify: PASS
  replay: RTMR = SHA384(previous RTMR || event digest)
  events replayed: 16
  RTMR0:
    quote:    ddcb00...
    replayed: ddcb00...
  RTMR1:
    quote:    799266...
    replayed: 799266...
  RTMR2:
    quote:    000000...
    replayed: 000000...
  RTMR3:
    quote:    652655...
    replayed: 652655...
[*] Release manifest measurement check: PASS
  measurements: container.image.cmaas-runtime
Attestation verify: PASS
```

`attestation verify` 会联网获取 TDX Quote 验证所需的 collateral，无法获取时验证失败。可通过 `--pccs-url` 显式指定 Intel PCS 或兼容 PCCS；未设置时，SDK 依次从 `PCCS_URL`、`/etc/sgx_default_qcnl.conf` 和默认阿里云 PCCS 中选择服务。设置 `CMAAS_DEBUG=true` 可启用额外的 TDX verifier 诊断信息，且只有精确值 `true` 才会启用。

## 验证透明日志条目

`transparency-log list` 只读取本地报告，展示该请求关联的透明日志条目：

```bash
cmaas-audit transparency-log list \
  --report examples/reports.jsonl \
  --request-id d0e30a62-68ee-92fd-9b5b-00646ec26f02
```

输出示例：

```text
Request ID: d0e30a62-68ee-92fd-9b5b-00646ec26f02
Transparency log entries: 1
Entry 1 (rekor-v1):
  URL: https://rekor.sigstore.dev
  log index: 2279770888
  integrated time: 2026-07-29T07:26:56Z
  inclusion proof index: 2157866626
  tree ID: 1193050959916656506
```

可使用 `transparency-log verify` 命令从本地透明度报告中选择某个请求，验证对应透明日志条目：

```bash
cmaas-audit transparency-log verify \
  --report examples/reports.jsonl \
  --request-id d0e30a62-68ee-92fd-9b5b-00646ec26f02
```

该命令用于验证投递到指定透明日志服务的日志条目。未指定 `--rekor-url` 时默认使用 `https://rekor.sigstore.dev`，指定后则使用显式配置的 URL，需要选择多个服务时可重复传入该参数。

验证时，工具根据条目 checkpoint 中的 tree ID 从对应 Rekor 获取日志公钥，用于验证 checkpoint、SET 和 inclusion proof。发布清单的 payload hash 和 DSSE 签名也会一并验证；DSSE 签名公钥默认使用工具内置值，也可通过 `--log-entry-public-key log-entry.pem` 指定。

验证通过时，工具会先展示每个检查项，再在最后给出总体验证结果：

```text
Request ID: d0e30a62-68ee-92fd-9b5b-00646ec26f02
Checks:
[*] Rekor log entry 0: PASS
  log URL: https://rekor.sigstore.dev
  log index: 2157866626
  checkpoint tree size: 2157944460
  checkpoint root hash: 1c87a9...
  inclusion proof hashes: 23
  consistency proof: SKIPPED (no checkpoint-state-dir)
Transparency log verify: PASS
```

指定 `--checkpoint-state-dir` 后，工具会在该目录下维护本地 checkpoint 状态文件，用于后续执行时验证本次 checkpoint 与历史 checkpoint 之间的 consistency proof。该参数指定的是本地 checkpoint 状态目录，不是本地透明度报告目录。

```bash
cmaas-audit transparency-log verify \
  --report examples/reports.jsonl \
  --request-id d0e30a62-68ee-92fd-9b5b-00646ec26f02 \
  --checkpoint-state-dir ./checkpoint-state
```

## 验证发布制品

### 查看发布清单

可使用 `release dump` 命令查看某个请求所包含的制品发布清单及其对应参考值。

```bash
cmaas-audit release dump \
  --report examples/reports.jsonl \
  --request-id d0e30a62-68ee-92fd-9b5b-00646ec26f02
```

输出示例：

```text
Request ID: d0e30a62-68ee-92fd-9b5b-00646ec26f02
Release manifest: schemaVersion=1.0.0
[*] container.image.cmaas-runtime
  value: "sha256:d42f6e1b2aafb59383d0892824aebf5e0a2e27dad989a3fb26552a6e77e4be46"
```

### 验证发布制品

可使用 `release verify-artifacts` 命令来本地验证发布制品与发布清单中记录的参考值是否一致。

> 发布制品下载地址请联系阿里云获取。

基于本地透明度报告验证容器镜像制品：

```bash
cmaas-audit release verify-artifacts \
  --report examples/reports.jsonl \
  --request-id d0e30a62-68ee-92fd-9b5b-00646ec26f02 \
  --artifact container.image.cmaas-runtime=/path/to/cmaas-runtime-oci.tar
```

`--artifact` 使用 `制品类别=本地制品路径` 的格式。

> 当前支持 `container.image.cmaas-runtime` 容器镜像验证。

验证通过时，工具会输出每个制品的复算过程，并在最后给出总体验证结果：

```text
Request ID: d0e30a62-68ee-92fd-9b5b-00646ec26f02
Checks:
[*] container.image.cmaas-runtime artifact verify: PASS
  verifier: oci_image_archive_integrity
  path: /absolute/path/to/cmaas-runtime-oci.tar
  format: oci-archive
  image manifest digest check: release manifest == OCI index descriptor == computed manifest blob digest
  release manifest digest: sha256:d42f6e1b...
  OCI index descriptor digest: sha256:d42f6e1b...
  OCI manifest blob: blobs/sha256/d42f6e1b...
  computed image manifest digest: sha256:d42f6e1b...
  OCI config blob check: size and sha256 match descriptor (sha256:...)
  OCI layer blob check: 57 blobs; size and sha256 match descriptors
Release artifacts verify: PASS
```
