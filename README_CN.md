# ngxvet

零依赖的 **Nginx 配置文件** 静态安全审计 CLI，纯 Go 1.22+ 单二进制实现 Gixy 级漏洞检测（`alias` 路径穿越、`proxy_pass` SSRF、`$uri` CRLF 响应拆分、`add_header` 继承丢失与弱 TLS），原生支持 Table、JSON 与 SARIF 2.1.0 输出。

[English](README.md)

## 核心特性

- **零外部依赖**：纯 Go 1.22+ 标准库递归配置解析器，无需 Python 运行时或安装 Nginx 即可在 CI 中毫秒级运行。
- **14 条核心安全规则（`NGX001`–`NGX014`）**：检测 `alias` 差一斜杠路径穿越、`proxy_pass` 客户端变量 SSRF、`$uri`/`$document_uri` CRLF 注入、`proxy_ssl_verify off`、过时 SSL/TLS 与弱加密套件、`location` 嵌套 `add_header` 静默丢弃父级安全头、`autoindex on`、通配/反射 CORS、`server_tokens`、明文 80 端口未跳转 HTTPS、缺 `always` 安全头、`client_max_body_size 0`、`merge_slashes off`/隐藏文件暴露及 `access_log off`。
- **CI 原生集成**：支持 `# ngxvet:ignore` 行内/文件级抑制、SARIF 2.1.0（含 CWE 标签）、`--fail-on`、`--ignore`、`--demo` 与标准输入 `-`。

## 安装与快速体验

```bash
go install github.com/zhaizhoux/ngxvet/cmd/ngxvet@latest
ngxvet --demo
```

## 开源协议

MIT
