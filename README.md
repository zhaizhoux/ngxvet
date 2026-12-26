# ngxvet

Zero-dependency static security linter for **Nginx configuration files** (`nginx.conf`, `conf.d/*.conf`, `sites-enabled/*`) — a single Go binary covering Gixy-class vulnerabilities (off-by-slash `alias` traversal, `proxy_pass` SSRF, CRLF response splitting, `add_header` inheritance drops, weak TLS) with Table, JSON, and SARIF 2.1.0 output.

[中文文档](README_CN.md)

## Why ngxvet?

`nginx -t` validates syntax, not security. Meanwhile, Python-based analyzers like `gixy` require Python + `pyparsing` dependencies and lack native SARIF 2.1.0 output for GitHub Code Scanning. `ngxvet` ships as a zero-dependency Go binary that audits Nginx configs statically in CI in milliseconds.

- **Zero dependencies**: Pure Go 1.22+ standard library recursive block parser — no Python runtime or live Nginx binary needed.
- **14 Nginx security & hardening rules (`NGX001`–`NGX014`)**: Catches off-by-slash `alias` path traversal, `proxy_pass` SSRF variables, `$uri`/`$document_uri` CRLF response splitting, `proxy_ssl_verify off`, deprecated SSL/TLS & weak ciphers, nested `add_header` inheritance drops, `autoindex on`, wildcard/reflected CORS, `server_tokens`, plaintext port 80 without HTTPS redirect, missing security headers / `always` flag, `client_max_body_size 0`, `merge_slashes off` & exposed dotfiles, and `access_log off`.
- **Inline suppressions & CI-native output**: Supports `# ngxvet:ignore NGX001`, `# ngxvet:ignore-file NGX014`, Table, JSON, and **SARIF 2.1.0** with CWE tags.

## Install

```bash
go install github.com/zhaizhoux/ngxvet/cmd/ngxvet@latest
```

Or build from source:

```bash
git clone https://github.com/zhaizhoux/ngxvet.git
cd ngxvet
go build -o ngxvet ./cmd/ngxvet
```

## Quick Start

```bash
ngxvet --demo
ngxvet /etc/nginx/nginx.conf
ngxvet --format sarif --fail-on medium ./deploy/nginx/ > ngxvet.sarif
cat nginx.conf | ngxvet -
```

### Real CLI Output (`ngxvet --demo --fail-on none`)

```text
CRITICAL NGX001 demo/nginx.conf:17  Off-by-slash alias traversal: `location /static` lacks trailing `/` while `alias /var/www/static/` ends with `/`
         fix: Add a matching trailing slash to the `location` prefix (e.g. `location /static/ { alias /var/www/static/; }`).
CRITICAL NGX002 demo/nginx.conf:23  `proxy_pass http://$arg_target/api` interpolates client-controlled variable in upstream host (SSRF risk)
         fix: Route `proxy_pass` only to fixed upstream blocks or validated `map` allowlists.
CRITICAL NGX004 demo/nginx.conf:24  `proxy_ssl_verify off;` disables upstream TLS certificate verification
         fix: Set `proxy_ssl_verify on;` and configure `proxy_ssl_trusted_certificate`.
CRITICAL NGX003 demo/nginx.conf:28  `return` uses URL-decoded $uri/$document_uri instead of $request_uri (CRLF injection risk)
         fix: Use `$request_uri` instead of `$uri`/`$document_uri` in `return`, `rewrite`, and `add_header`.
HIGH     NGX009 demo/nginx.conf:2  `server_tokens on;` exposes exact Nginx version in headers and error pages
         fix: Set `server_tokens off;` in the `http` or `server` block.
HIGH     NGX009 demo/nginx.conf:6  Server block does not set `server_tokens off;` (defaults to exposing Nginx version)
         fix: Set `server_tokens off;` in the `http` or `server` block.
HIGH     NGX005 demo/nginx.conf:12  `ssl_protocols` enables deprecated protocol "TLSv1"
         fix: Set `ssl_protocols TLSv1.2 TLSv1.3;` and use modern AEAD ciphers.
HIGH     NGX008 demo/nginx.conf:14  Permissive CORS `add_header Access-Control-Allow-Origin *`
         fix: Validate `$http_origin` against a strict `map` allowlist before setting Access-Control-Allow-Origin.
HIGH     NGX007 demo/nginx.conf:18  `autoindex on;` exposes directory listings
         fix: Set `autoindex off;` (or remove `autoindex on;`).
HIGH     NGX006 demo/nginx.conf:19  `add_header` inside `location /static` silently drops inherited security header(s): strict-transport-security
         fix: Repeat required security headers (HSTS, X-Content-Type-Options, CSP) in the nested `location` block or move them into a shared `include` snippet.
MEDIUM   NGX012 demo/nginx.conf:3  `client_max_body_size 0;` disables request body size limit (upload DoS risk)
         fix: Set an explicit limit such as `client_max_body_size 10m;`.
MEDIUM   NGX013 demo/nginx.conf:4  `merge_slashes off;` can bypass prefix location access controls
         fix: Keep `merge_slashes on` and add `location ~ /\. { deny all; }` to static file servers.
MEDIUM   NGX010 demo/nginx.conf:6  Plaintext `listen 80` server block does not redirect to HTTPS
         fix: Redirect port 80 traffic with `return 301 https://$host$request_uri;`.
MEDIUM   NGX011 demo/nginx.conf:6  Server block is missing security headers: X-Content-Type-Options, X-Frame-Options/Content-Security-Policy
         fix: Add HSTS, X-Content-Type-Options, and X-Frame-Options/CSP with the `always` parameter.
MEDIUM   NGX013 demo/nginx.conf:6  Static `root` server block has no `location ~ /\. { deny all; }` rule to protect hidden files (.git, .env)
         fix: Keep `merge_slashes on` and add `location ~ /\. { deny all; }` to static file servers.
MEDIUM   NGX011 demo/nginx.conf:13  Security header `add_header Strict-Transport-Security` omits `always` (dropped on 4xx/5xx responses)
         fix: Add HSTS, X-Content-Type-Options, and X-Frame-Options/CSP with the `always` parameter.
LOW      NGX014 demo/nginx.conf:10  Server block disables `access_log off;`
         fix: Enable structured access logging on production `server` blocks (limit `access_log off;` to health-check locations only).

Summary: 1 file(s) scanned (1 server(s)), 17 issue(s) (critical=4 high=6 medium=6 low=1)
```

## Rules (`ngxvet --list-rules`)

| ID | Severity | Category | CWE | Check |
| --- | --- | --- | --- | --- |
| `NGX001` | CRITICAL | traversal | CWE-22 | Off-by-slash `alias` directive enables path traversal |
| `NGX002` | CRITICAL | ssrf | CWE-918 | Unvalidated client-controlled variable in `proxy_pass` enables SSRF |
| `NGX003` | CRITICAL | injection | CWE-113 | Decoded `$uri` or `$document_uri` in `return`/`rewrite`/`add_header` enables CRLF injection |
| `NGX004` | CRITICAL | tls | CWE-295 | `proxy_ssl_verify off` disables upstream TLS certificate verification |
| `NGX005` | HIGH | tls | CWE-327 | Deprecated SSL/TLS protocol or weak cipher suite enabled |
| `NGX006` | HIGH | headers | CWE-693 | Nested `add_header` silently drops parent `server`/`http` security headers |
| `NGX007` | HIGH | disclosure | CWE-200 | `autoindex on` exposes directory listings |
| `NGX008` | HIGH | headers | CWE-942 | Wildcard CORS `*` or reflected `$http_origin` |
| `NGX009` | HIGH | disclosure | CWE-200 | `server_tokens` not disabled (leaks exact Nginx version) |
| `NGX010` | MEDIUM | tls | CWE-319 | Plaintext port 80 server block does not redirect to HTTPS |
| `NGX011` | MEDIUM | headers | CWE-693 | Missing core security headers or `add_header` omits `always` flag |
| `NGX012` | MEDIUM | dos | CWE-400 | `client_max_body_size 0` disables upload size limits |
| `NGX013` | MEDIUM | access-control | CWE-284 | `merge_slashes off` or static `root` server missing hidden dotfile deny rule |
| `NGX014` | LOW | logging | CWE-778 | Server block disables `access_log off` |

## Comparison

| Tool | Zero dependencies | Gixy-class security rules | Inline ignore comments | SARIF 2.1.0 |
| --- | --- | --- | --- | --- |
| **ngxvet** | Yes (Go stdlib) | Yes (14 rules + CWE) | Yes | Yes |
| `yandex/gixy` | No (Python + deps) | Yes | No | No |
| `nginx -t` | Requires Nginx binary | Syntax only | No | No |

## License

MIT
