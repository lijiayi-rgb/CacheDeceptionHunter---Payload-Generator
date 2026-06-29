# CacheDeceptionHunter

自动化 Web 缓存欺骗漏洞扫描器，用于检测目标站点是否存在可将敏感数据缓存并泄露的风险。

## 功能特性

- **智能 Payload 生成**  
  内置丰富的规则模板（路径添加、静态扩展伪装、分隔符、路径遍历、编码变体、大小写、空字节、双扩展等），可快速生成大量测试用例。  
  可选接入 LLM（OpenAI 兼容接口）进行语义级 Payload 生成与反馈精炼。

- **Burp Suite 集成**  
  所有请求经由 Burp Suite 代理（默认 `127.0.0.1:8080`）发出，便于在 Burp 中查看、重放、审计完整流量。

- **精确的缓存分析**  
  对同一 URL 进行两次间隔请求，对比响应体哈希、缓存相关响应头（如 X-Cache、CF-Cache-Status、Age 等），自动判断是否命中缓存，并给出三级可信度（confirmed / likely / possible）。

- **敏感数据检测**  
  内置常见敏感信息模式（API Key、token、password、email、credit card 等），自动标记包含敏感数据的缓存响应。

- **不同会话验证**  
  支持使用另一套 Cookie（或不带 Cookie）二次验证，确认缓存数据是否在用户间共享。

- **批量扫描与报告**  
  依次发送 Payload、筛选可疑 URL、执行深度缓存分析，最终输出清晰的确认报告。

## 工作流程

1. **生成 Payload** —— 根据基础路径和可选响应预览，生成数十个变形请求路径。
2. **批量发送** —— 通过 Burp 代理发送请求，收集响应状态码、响应头、响应体。
3. **初筛可疑 URL** —— 识别响应体包含敏感关键词的请求。
4. **缓存行为分析** —— 对可疑 URL 进行二次请求，比对内容与缓存标识。
5. **输出发现** —— 列出确认的缓存欺骗漏洞及细节。

## 安装依赖

- Python 3.8+
- Burp Suite（社区版或专业版均可），确保代理监听在配置的端口
- 安装 Python 依赖：

```bash
pip install httpx openai
```

若无需 AI 增强功能，`openai` 包可不安装（脚本会自动跳过）。

## 使用方法

### 1. 启动 Burp Suite 代理

在 Burp 的 `Proxy > Options` 中确认代理监听地址为 `127.0.0.1:8080`（或自定义端口），并保持拦截关闭。

### 2. 运行扫描

```bash
python main.py --base-url https://target.com --path /my-account --cookie "session=abc123"
```

### 命令行参数

| 参数 | 必选 | 说明 | 默认值 |
|------|------|------|--------|
| `--base-url` | 是 | 目标网站根地址，如 `https://example.com` | - |
| `--path` | 否 | 待测试端点路径 | `/my-account` |
| `--cookie` | 否 | 登录凭证，格式 `"key1=val1; key2=val2"` | 无 |
| `--delay` | 否 | 请求间隔（秒），避免触发速率限制 | `0.3` |
| `--proxy` | 否 | Burp 代理地址 | `http://127.0.0.1:8080` |
| `--no-analysis` | 否 | 跳过缓存分析，仅输出可疑 URL | 默认执行分析 |

### 示例输出

```
🎯 目标: https://target.com/my-account
🍪 Cookie: 已设置
⏱️  请求间隔: 0.3秒
🔌 代理: http://127.0.0.1:8080

🔧 正在生成测试 Payload...
✅ 生成了 45 个 Payload

📤 开始发送 45 个请求...
   [1/45] /my-account/abc.js
   ...

📊 扫描完成: 总共 45 个请求，3 个可疑 URL

⚠️ 可疑 URL 列表:
   - https://target.com/my-account/xzy.js
   ...

🔍 正在启动缓存行为分析...
   [1/3] 分析: https://target.com/my-account/xzy.js
      ✅ 确认缓存: confirmed

🏁 最终确认的缓存欺骗漏洞
✅ [CONFIRMED] https://target.com/my-account/xzy.js
   包含敏感数据: True
   缓存头(首次): {'X-Cache': 'MISS'}
   缓存头(二次): {'X-Cache': 'HIT'}
```

## 注意事项

- **仅限授权测试**：请确保已获得目标系统所有者的书面授权，遵守当地法律法规。
- **Burp 代理必须保持运行**：所有流量经由 Burp 发送，关闭代理会导致请求失败。
- **Cookie 时效性**：部分站点会话较短的 Cookie 可能中途失效，建议使用长期有效的凭证或配合刷新机制。
- **AI 增强功能**：若需启用 LLM 生成，请修改 `main.py` 中 `AdaptivePayloadGenerator` 的初始化参数，并设置 `OPENAI_API_KEY` 环境变量或直接传入客户端实例。默认使用 `deepseek-chat` 模型，可自行替换为其它兼容模型。

## 自定义扩展

- **增加敏感数据模式**：编辑 `cache_analyzer.py` 中的 `SENSITIVE_PATTERNS` 列表。
- **调整缓存判定规则**：修改 `CACHE_HEADERS` 列表以适配不同 CDN 或缓存服务器。
- **自定义 Payload 模板**：在 `payload_gen.py` 的 `RuleBasedGenerator` 中添加新的生成逻辑。

## 许可证

本项目仅供安全研究与授权评估使用，作者不承担任何滥用造成的法律后果。

---

**CacheDeceptionHunter** — 让缓存欺骗无处遁形。