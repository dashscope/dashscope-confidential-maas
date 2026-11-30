# 阿里云百炼机密推理服务

> English version: [README.md](README.md)

## 项目简介

CMaaS（Confidential Model as a Service，机密推理服务）是一套基于可信执行环境（TEE，例如 Intel TDX）构建的可验证推理解决方案。它通过 TEE 隔离、端到端加密以及远程证明等机制解决 AI 推理过程中的数据隐私问题。

系统从以下三个关键维度构建信任：**安全通道（Secure Channel）** 提供端到端加密的通信链路；**可证明节点（Attested Node）** 提供可验证的执行环境；**可验证代码（Verified Code）** 提供可审计的软件供应链证明。三者共同提供完整的安全保证：

- **端到端加密**：在 HTTPS 之上建立从客户端到机密推理节点的业务层加密通道。每台 TEE 节点随机生成根私钥用于会话密钥协商，每次会话派生临时密钥。所有密钥保存在客户端内存及节点的 TEE 保护内存中，SDK 和推理服务不会将其持久化到磁盘
- **安全加固与度量**：依托芯片级硬件隔离与软件加固双重机制，对启动链路及运行时环境实施全链路度量；块存储层面，根分区基于 Merkle Tree 机制保障完整性，数据分区采用一次性密钥加密保障机密性
- **软硬件透明度**：客户端直接访问 TEE 厂商验证硬件生成的远程证明报告真实性，并检查透明日志服务以确认服务端软件制品的完整性

完整的系统安全架构设计请参考[架构文档](docs/architecture_zh.md)。

## 如何使用

### 总览

CMaaS 客户端 SDK 将各类安全加固机制的复杂性抽象为简单易用的 API，开发者只需做极小的代码改动，就能在应用中集成机密推理能力。

- **SDK 库** (`sdk/`)：核心客户端实现，包含远程证明、验证与加密逻辑
- **CLI 工具** (`cmd/cmaas-client/`)：演示 SDK 用法的命令行工具
- **OpenAI 兼容代理** (`cmd/openai-proxy/`)：基于 SDK 的 HTTP 服务，对外暴露 `/v1/chat/completions` 和 `/v1/responses`，使现有的 OpenAI 客户端无需改动即可接入机密推理服务
- **Anthropic 兼容代理** (`cmd/anthropic-proxy/`)：基于 SDK 的 HTTP 服务，对外暴露 `/v1/messages`，使 Anthropic SDK 和 Claude Code 仅需修改 `base_url` 即可接入机密推理服务
- **审计工具** (`cmd/cmaas-audit/`)：用于离线验证本地透明度报告

SDK 在内部对以下几方面进行管理：

1. **传输管理**：管理百炼 HTTP/SSE 链路的同节点路由、并发请求与自动会话恢复
2. **TEE 远程证明**：验证 TEE Quote 签名与 EventLog 完整性，并通过公钥缓存降低负载均衡部署下的开销
3. **透明日志验证**：基于透明日志服务校验 release manifest，确保推理节点运行的是经过审计的已知软件版本
4. **加密请求**：基于 RA 进行密钥协商，并对所有推理数据进行端到端加密

该设计确保明文 prompt 与响应永远不离开客户端本地或 TEE 隔离内存，从而在整个推理生命周期中提供端到端机密性。

### 快速开始（CLI）

CMaaS CLI 既是一个参考实现，也是机密推理的测试工具。

#### 构建与运行

```bash
# 在代码库根目录执行
make client

export DASHSCOPE_API_KEY=your_api_key
bin/cmaas-client \
  --endpoint https://{WorkspaceId}.cn-beijing.maas.aliyuncs.com/api/v1/services \
  --model    <code> \
  --prompt   "What is confidential computing?" \
  --stream
```

#### CLI 参数

| 参数 | 是否必填 | 默认值 | 说明 |
|------|----------|--------|------|
| `--endpoint` | 是 | *(无)* | 百炼网关 endpoint 地址 |
| `--model`    | 是 | *(无)* | 用于网关路由的模型名 |
| `--prompt`   | 是 | *(无)* | 待发送的推理 prompt |
| `--stream`   | 否 | `false` | 是否启用流式模式 |
| `--transparency-report-dir` | 否 | 随操作系统而定 | 本地透明审计报告的保存目录 |
| `--no-prompt-in-transparency-report` | 否 | `false` | 本地透明审计报告中不包含 prompt |

**注意**：必须通过 `DASHSCOPE_API_KEY` 环境变量传入用于鉴权的 API Key。

### 快速开始（SDK）

SDK 提供 `Client` 和 `SessionManager` 两套 API，均支持远程证明、请求加密与响应解密。

`ChatCompletionRequest` 的采样参数（如 `Temperature`、`TopP`、`MaxTokens`）沿用 OpenAI Chat Completion API 的命名习惯，便于上手。SDK 同时支持函数/工具调用（`Tools`、`ToolChoice`、`ParallelToolCalls`）、推理类（reasoning）模型（`ReasoningContent`/`Reasoning` 字段以及 `ThinkingTokenBudget`），并通过统一的 `Chunks` 流式通道返回文本、推理、logprobs 和工具调用增量。

#### Client

`Client` 在初始化时指定模型，后续通过 `Chat` 发起推理请求。

```go
client, err := sdk.NewClient(&sdk.Options{
    Endpoint: "https://{WorkspaceId}.cn-beijing.maas.aliyuncs.com/api/v1/services", // 百炼网关 endpoint 地址
    APIKey:   os.Getenv("DASHSCOPE_API_KEY"),                                   // 百炼 API Key
    Model:    "<code>",                                                         // 百炼上的模型名
})
if err != nil {
    return err
}
defer client.Close()

completion, err := client.Chat(context.Background(), &sdk.ChatCompletionRequest{
    Messages: []sdk.Message{
        {Role: "user", Content: "What is confidential computing?"},
    },
    MaxTokens:   sdk.Int(2048),   // 最大响应 token 数（按需调整）
    Temperature: sdk.Float(0.7),  // 采样温度（按需调整）
})
if err != nil {
    return err
}

// 已解密的推理结果
fmt.Println("Response:", completion.Content)

// 查看远程证明结果
fmt.Printf("Verified At: %v\n", completion.Attestation.VerifiedAt)
fmt.Printf("TEE Type: %s\n", completion.Attestation.Bundle.TEEType)
```

#### SessionManager

`SessionManager` 支持在每次 `Chat` 调用时指定模型，并按模型和请求的亲和标识管理加密会话。同一模型、同一亲和标识下的请求会尽量复用会话，以减少重复密钥协商并提供亲和性路由。

```go
manager, err := sdk.NewSessionManager(&sdk.SessionManagerOptions{
    Options: sdk.Options{
        Endpoint: "https://{WorkspaceId}.cn-beijing.maas.aliyuncs.com/api/v1/services",
        APIKey:   os.Getenv("DASHSCOPE_API_KEY"),
    },
})
if err != nil {
    return err
}
defer manager.Close()

completion, err := manager.Chat(context.Background(), "<code>", nil, &sdk.ChatCompletionRequest{
    Messages: []sdk.Message{{Role: "user", Content: "What is confidential computing?"}},
    MaxTokens: sdk.Int(2048),
})
if err != nil {
    return err
}
fmt.Println("Response:", completion.Content)
```

#### 流式推理

两套 API 均通过设置 `Stream: true` 启用流式输出，并通过 `Chunks` 返回增量结果。以下以 `Client` 为例；使用 `SessionManager` 时，将调用替换为 `manager.Chat(ctx, model, nil, req)`，结果处理方式相同。

```go
completion, err := client.Chat(ctx, &sdk.ChatCompletionRequest{
    Messages: []sdk.Message{{Role: "user", Content: "Write a story"}},
    Stream:   true,
    MaxTokens:   sdk.Int(2048),
    Temperature: sdk.Float(0.7),
})
if err != nil {
    return err
}

// 从统一流式通道中读取并打印文本
for chunk := range completion.Chunks {
    fmt.Print(chunk.Content)
}
fmt.Println() // 流结束后补换行
if completion.Error != nil {
    return completion.Error
}

// 查看远程证明结果
fmt.Printf("Verified At: %v\n", completion.Attestation.VerifiedAt)
fmt.Printf("TEE Type: %s\n", completion.Attestation.Bundle.TEEType)
```

应持续读取 `Chunks` 直至通道关闭，随后检查 `completion.Error`。提前停止读取时，应取消请求 context。两套 API 的 `Close()` 均会取消尚未结束的流式请求，并在相关透明审计报告写入完成后返回。

更多用法可参考独立示例：[思考模式](examples/reasoning/main.go)和[工具调用](examples/streaming-tools/main.go)。

#### 图片输入

两套 API 均支持通过 `Message.ContentParts` 发送图文消息，需使用支持图片输入的模型。图片以 Base64 Data URL 传入，目前不支持直接传入公网 URL。以下以 JPEG 图片为例：

```go
imageBytes, err := os.ReadFile("image.jpg")
if err != nil {
    return err
}
dataURL := "data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(imageBytes)

completion, err := client.Chat(context.Background(), &sdk.ChatCompletionRequest{
    Messages: []sdk.Message{{
        Role: "user",
        ContentParts: []sdk.ContentPart{
            {Type: "text", Text: "Describe this image."},
            {Type: "image_url", ImageURL: &sdk.ImageURL{URL: dataURL}},
        },
    }},
})
if err != nil {
    return err
}
fmt.Println(completion.Content)
```

#### SDK 配置项

以下为 `Options` 的常用配置。`Client` 直接使用 `Options`；`SessionManager` 通过 `SessionManagerOptions.Options` 设置相同的网关、安全验证与审计配置。`Model` 仅由 `Client` 在初始化时设置，`SessionManager` 的模型在每次 `Chat` 调用时指定。

```go
type Options struct {
    Endpoint string     // 百炼网关 endpoint 地址（必填）
    APIKey   string     // 百炼 API Key（必填）
    Model    string     // 百炼上的模型名（Client API 必填）
    ProxyURL string     // 网关与 PCCS 请求使用的可选 HTTP(S) 正向代理

    PubKeyCacheTTL           time.Duration // 服务端公钥缓存 TTL（默认 12h，-1 表示禁用）
    GatewayExtraHeaders      http.Header   // 访问百炼网关时附加的自定义 Header

    TransparencyLogs          []sdk.TransparencyLogConfig // 可信透明日志实例配置
    TransparencyReportDir     string                      // 审计报告目录（默认随操作系统而定）
    NoPromptInTransparencyReport bool                     // 本地透明审计报告中不包含 prompt
    DisableTransparencyReport bool                        // 关闭本地审计报告持久化

    AllowAttestationFallback bool // 允许远程证明失败时自动降级（默认 false）
}
```

**字段详解**：

- **`Endpoint`**：百炼网关 endpoint 地址。

- **`ProxyURL`**：网关和 PCCS 请求使用的可选 HTTP(S) 正向代理。显式设置时覆盖环境代理配置，留空时沿用默认行为。

- **`PubKeyCacheTTL`**：远程证明验证需要从 TEE 厂商拉取 collateral，并查询透明日志的 inclusion proof，可能引入显著时延。为降低开销，SDK 支持对已验证的服务端公钥进行缓存。在负载均衡部署中，客户端可能连接到多个后端节点，缓存机制可以显著加速对已验证节点的再次连接。如希望强制每次都执行完整验证，可将该值设为 `-1` 以禁用缓存。

- **`GatewayExtraHeaders`**：附加到百炼网关请求的 Header。

- **`TransparencyLogs`**：配置可信透明日志实例。为空时使用 SDK 内置的 Rekor 配置。

- **`TransparencyReportDir`**：指定可审计的透明报告存储目录。为空时使用各操作系统的默认目录：
  - macOS：`~/Library/Application Support/dashscope-confidential-maas/transparency-reports/`
  - Linux：`$XDG_DATA_HOME/dashscope-confidential-maas/transparency-reports/`
  - Windows：`%APPDATA%\dashscope-confidential-maas\transparency-reports\`

- **`NoPromptInTransparencyReport`**：设为 `true` 后，本地透明审计报告中不包含 prompt，其他报告字段和远程证明材料仍正常保存。

- **`DisableTransparencyReport`**：设为 `true` 可关闭本地透明审计报告的持久化。（不建议）

- **`AllowAttestationFallback`**：默认关闭。开启后，允许在远程证明报告、透明日志或度量验证失败时进行降级。临时密钥签名验证和密钥派生仍然强制执行，但返回结果的 `VerifiedAt` 为零值。

**SessionManager 会话配置**：

| 参数 | 默认值 | 说明 |
|---|---|---|
| `SessionsPerModel` | `8192` | 每模型最大缓存会话数，超出后按 LRU 淘汰 |
| `SessionTTL` | `480s` | 会话空闲过期时间 |

**环境变量**：

以下环境变量对基于 SDK 构建的应用生效。

- **`CMAAS_GATEWAY_EXTRA_HEADERS`**：设置访问百炼网关时附加的 Header，格式为逗号分隔的 `name=value`，优先级低于 `GatewayExtraHeaders`。
- **`CMAAS_DEBUG`**：设为 `true` 可启用 SDK 诊断日志；各代理还会记录完整的明文 HTTP 请求体与响应体。

#### 会话亲和

`SessionManager` 支持基于常用 Agent 的会话标识与请求前缀等内容自动生成会话亲和标识，从而尽量保持相关请求的亲和性。

如需显式指定会话亲和标识，可设置 `X-DashScope-CMaaS-Proxy-Affinity`：直接使用 SDK 时通过 `Chat` 的 `headers` 参数传入，使用代理时通过 HTTP 请求头传入。

### 协议兼容 HTTP 代理

针对面向 OpenAI 或 Anthropic 协议构建的集成场景，本仓库提供基于 SDK 的本地兼容 API HTTP 代理 `openai-proxy`/`anthropic-proxy`（以及合并两种兼容 API 的统一代理 `cmaas-api-proxy`）。本地兼容代理均基于 SDK 的 `SessionManager` 进行构建。

> **注意**：所有代理均会处理明文推理请求，必须运行在用户的可信环境中。

各代理默认均监听 `127.0.0.1:8080`。同一主机运行多个代理进程时，需要通过 `--listen` 为各进程指定不同端口。如需允许其他主机访问，必须通过 `--listen` 显式指定非回环地址（例如 `0.0.0.0:8080`），并配置网络访问控制，避免将未受保护的代理服务直接暴露到不可信网络。

#### OpenAI 兼容代理 (`cmd/openai-proxy/`)

实现了 OpenAI HTTP API 的相应功能，支持流式输出、函数/工具调用、推理类模型功能（`reasoning_content`、`thinking_budget`、`enable_thinking`）。

```bash
# 在代码库根目录执行
make openai-proxy

export DASHSCOPE_API_KEY=your_api_key
bin/openai-proxy \
  --endpoint https://{WorkspaceId}.cn-beijing.maas.aliyuncs.com/api/v1/services \
  --listen   127.0.0.1:8080
```

提供的端点：

- `POST /v1/chat/completions`  —— OpenAI Chat Completions（支持流式与非流式）
- `POST /v1/responses` —— OpenAI Responses（支持流式与非流式）

参数：

| 参数 | 是否必填 | 默认值 | 说明 |
|------|----------|--------|------|
| `--endpoint`  | 是 | *(无)*  | 百炼网关 endpoint 地址 |
| `--model` | 否 | *(无)* | 模型列表，多个名称用逗号分隔 |
| `--served-model-name` | 否 | *(无)* | 模型别名，仅支持单模型配置 |
| `--listen`    | 否 | `127.0.0.1:8080` | HTTP 监听地址；如需远程访问须显式指定非回环地址 |
| `--sessions-per-model` | 否 | `8192` | 每模型最多缓存的会话数 |
| `--session-ttl` | 否 | `480s` | 空闲会话过期时间 |
| `--workers` | 否 | `0` | 已不生效 |
| `--max-concurrency` | 否 | `0` | 最大并发请求数，`0` 表示不限制 |
| `--cache-ttl` | 否 | `12h`   | 服务端公钥缓存 TTL（`0` 表示禁用） |
| `--transparency-report-dir` | 否 | 随操作系统而定 | 本地透明审计报告的保存目录 |
| `--no-prompt-in-transparency-report` | 否 | `false` | 本地透明审计报告中不包含 prompt |

> **参数与接口移除变更提示**：自 v0.3.2 版本起，`--model`、`--served-model-name` 和 `--workers` 参数已不推荐再使用。自 v0.4.0 版本将移除这三个参数及 `/v1/models`、`/models` 接口。
>
> 自 v0.3.2 版本起，推理模型由每次请求的 `model` 指定，不受 `--model` 列表限制。

启动前需要在环境中设置 `DASHSCOPE_API_KEY`。

##### OpenAI 兼容 Chat

使用 `curl` 调用 chat completions 示例：

```bash
curl http://localhost:8080/v1/chat/completions \
  -H "Content-Type: application/json" \
  -d '{
    "model": "<code>",
    "messages": [
      {"role": "system", "content": "You are a helpful assistant."},
      {"role": "user",   "content": "What is confidential computing?"}
    ],
    "temperature": 0.7,
    "max_tokens": 128,
    "stream": false
  }'
```

使用 OpenAI Python SDK 调用 chat completions 示例：

```python
from openai import OpenAI

client = OpenAI(base_url="http://localhost:8080/v1", api_key="ignored")
resp = client.chat.completions.create(
    model="<code>",
    messages=[
        {"role": "system", "content": "You are a helpful assistant."},
        {"role": "user",   "content": "What is confidential computing?"},
    ],
    temperature=0.7,
    max_tokens=128,
)
print(resp.choices[0].message.content)
```

**注意**：

- Chat Completions 的图片输入使用 `image_url` 内容块，`image_url.url` 目前仅支持 Base64 Data URL，不支持公网 URL。

##### OpenAI 兼容 Responses

使用 `curl` 调用 responses 端点示例：

```bash
curl http://localhost:8080/v1/responses \
  -H "Content-Type: application/json" \
  -d '{
    "model": "<code>",
    "instructions": "You are a helpful assistant.",
    "input": "What is confidential computing?",
    "temperature": 0.7,
    "max_output_tokens": 128,
    "store": false,
    "stream": false
  }'
```

使用 OpenAI Python SDK 调用 responses 示例：

```python
from openai import OpenAI

client = OpenAI(base_url="http://localhost:8080/v1", api_key="ignored")
resp = client.responses.create(
    model="<code>",
    instructions="You are a helpful assistant.",
    input="What is confidential computing?",
    temperature=0.7,
    max_output_tokens=128,
    store=False,
)
print(resp.output_text)
```

**注意**：

- Responses 的图片输入使用 `input_image` 内容块，`image_url` 目前仅支持 Base64 Data URL，不支持公网 URL。
- Responses 仅支持无状态调用，不支持已存储的会话和后台执行相关参数（`previous_response_id`、`conversation`、`background`）。不支持联网搜索、代码执行等内置工具。

#### Anthropic 兼容代理 (`cmd/anthropic-proxy/`)

对外提供 Anthropic Messages API，使官方 Anthropic SDK 以及 Claude Code CLI 能够直接接入 CMaaS 后端。代理会把 Anthropic 协议翻译成 SDK 内部的 OpenAI 形态请求；同时把响应再翻译回 Anthropic 风格的流式事件（`message_start` / `content_block_*` / `message_delta` / `message_stop`）。

图片输入通过 `image` 内容块传入图片，`source` 目前仅支持 Base64 图片数据（设置 `type="base64"`、`media_type` 和 `data`），不支持公网 URL。

```bash
# 在代码库根目录执行
make anthropic-proxy

export DASHSCOPE_API_KEY=your_api_key
bin/anthropic-proxy \
  --endpoint https://{WorkspaceId}.cn-beijing.maas.aliyuncs.com/api/v1/services \
  --listen   127.0.0.1:8080
```

提供的端点：

- `POST /v1/messages` —— Anthropic Messages API（支持流式与非流式）

参数与 OpenAI 代理基本一致，同样需要在环境中设置 `DASHSCOPE_API_KEY`。

使用 `curl` 调用 messages 端点示例：

```bash
curl http://localhost:8080/v1/messages \
  -H "Content-Type: application/json" \
  -d '{
    "model": "<code>",
    "max_tokens": 128,
    "messages": [
      {"role": "user", "content": "What is confidential computing?"}
    ],
    "stream": false
  }'
```

使用 Anthropic Python SDK 调用示例：

```python
import anthropic

client = anthropic.Anthropic(base_url="http://localhost:8080", api_key="ignored")
resp = client.messages.create(
    model="<code>",
    max_tokens=128,
    messages=[{"role": "user", "content": "What is confidential computing?"}],
)
print(resp.content[0].text)
```

各代理在日志中都会打印本地生成的 `local_request_id`，并在获取到网关返回的 `request_id` 时一并记录，便于问题排查。

**环境变量**：

- **`CMAAS_ALLOW_ATTESTATION_FALLBACK`**：设为 `true` 可开启远程证明验证降级，默认关闭。启用时代理会输出安全告警。

#### 统一 API 代理 (`cmd/cmaas-api-proxy/`)

对外同时提供 OpenAI Chat Completions、OpenAI Responses 和 Anthropic Messages API，使 OpenAI 与 Anthropic 客户端能够通过同一个代理接入 CMaaS 后端。各端点支持的功能与上述对应代理一致。

```bash
# 在代码库根目录执行
make cmaas-api-proxy

export DASHSCOPE_API_KEY=your_api_key
bin/cmaas-api-proxy \
  --endpoint https://{WorkspaceId}.cn-beijing.maas.aliyuncs.com/api/v1/services \
  --listen   127.0.0.1:8080
```

提供的端点：

- `POST /v1/chat/completions` —— OpenAI Chat Completions API
- `POST /v1/responses` —— OpenAI Responses API
- `POST /v1/messages` —— Anthropic Messages API

调用方式参见上文 OpenAI Chat、OpenAI Responses 和 Anthropic Messages 的 `curl` 或 Python SDK 示例。

### 远程证明与离线审计

#### 远程证明结果

每次推理都会绑定一个 `AttestationResult`，提供该 TEE 服务端节点身份与完整性的可见信息：

- **`VerifiedAt`**：执行远程证明的时间戳
- **`Bundle`**：完整的 attestation bundle，包含 TEE 类型、服务端公钥、TEE evidence 和透明日志数据

调用 `result.TEEDetailsJSON()` 可以拿到 TEE 相关关键字段的 JSON 表示。对于当前支持的 Intel TDX 环境，包括：

- **MRTD**：TD 初始度量（VM 配置与初始代码的度量）
- **RTMR[0-3]**：固件、内核、应用等运行时度量寄存器
- **TD Attributes**：Trust Domain 的配置属性
- **Debug Enabled**：TEE 是否处于 debug 模式

> **TDX Collateral 服务与缓存**
>
> 验证 TDX Quote 时需要从 Intel PCS（或 PCCS 缓存服务）获取 Collateral 材料。当前 SDK 默认使用阿里云 PCCS 缓存服务，也支持通过环境变量或 QCNL 配置文件指定其他服务。
>
> **相关设置**
>
> - **`PCCS_URL`**：指定 PCS/PCCS 服务地址，优先级高于 QCNL 配置文件 `/etc/sgx_default_qcnl.conf` 中的 `PCCS_URL` 和默认阿里云 PCCS。例如在 `cn-beijing` 的 VPC 环境中可设置 `PCCS_URL=https://sgx-dcap-server-vpc.cn-beijing.aliyuncs.com`，也可以在 QCNL 配置文件中设置 `PCCS_URL=https://sgx-dcap-server-vpc.cn-beijing.aliyuncs.com/sgx/certification/v4/`。
> - **`PCCS_EXTRA_HEADERS`**：设置 PCS/PCCS 请求附加的 Header，格式为逗号分隔的 `name=value`。

#### 透明日志验证

> 透明日志验证进一步加强了信任链：它确保推理节点上运行的是经过审计的、可知版本的软件，而不仅仅是某段恰好能产生合法 TEE 度量的代码。

在密钥协商过程中，SDK 会自动执行以下透明日志验证步骤：

1. **校验日志条目完整性**：对每条 proof 条目验证其 DSSE 签名信封、RFC 6962 Merkle 包含证明，并依据透明日志公钥校验签名后的 checkpoint
2. **校验 Payload 哈希**：确认 release manifest 经过 JCS 规范化后的 SHA-256 与日志条目中记录的 payload 哈希一致
3. **校验 TEE 度量**：将 TEE evidence 中的度量值（对于 TDX：Quote 中的度量、EventLog 中的 UKI 哈希与容器摘要）与已验证的 release manifest 中的预期值进行比对

任一步骤失败时，密钥协商会被中止；只有显式启用 `AllowAttestationFallback` 时才允许降级继续。

**透明审计报告**

每次推理调用完成后，SDK 会向按日期和进程区分的 `reports-YYYY-MM-DD-PID.jsonl` 文件追加一条记录。相同的远程证明材料单独存放在 `attestation-materials/` 下，并通过内容哈希引用。记录包含：

- 本次请求的 prompt
- 请求状态和错误信息
- 是否使用了远程证明 fallback，以及对应的验证失败原因
- 会话绑定字段与验证时间戳
- 协商完成时对应的 TEE evidence 和透明日志材料引用

这些报告提供了一份持久化在本地、可离线审计与安全复核的可验证轨迹。离线验证方法参见 [CMaaS 审计工具](cmd/cmaas-audit/README_zh.md)。
