package analyzer

// Severity represents the impact level of an ngxvet finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
)

// SeverityRank orders severities from critical (4) down to low (1).
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

// Rule describes a built-in Nginx security or hardening rule.
type Rule struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Severity    Severity `json:"severity"`
	Category    string   `json:"category"`
	CWE         string   `json:"cwe,omitempty"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Fix         string   `json:"fix"`
}

// Finding represents a single issue detected in an Nginx configuration file.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	RuleName string   `json:"rule_name"`
	Severity Severity `json:"severity"`
	Category string   `json:"category"`
	CWE      string   `json:"cwe,omitempty"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Message  string   `json:"message"`
	Fix      string   `json:"fix"`
}

// Rules is the canonical catalog of all 14 ngxvet rules.
var Rules = []Rule{
	{
		ID:          "NGX001",
		Name:        "alias-path-traversal",
		Severity:    SeverityCritical,
		Category:    "traversal",
		CWE:         "CWE-22",
		Title:       "Off-by-slash alias directive enables path traversal",
		Description: "When a prefix `location` lacks a trailing slash (e.g. `location /static`) while `alias` ends with `/` (e.g. `alias /var/www/static/;`), requests to `/static../etc/passwd` escape the intended directory.",
		Fix:         "Add a matching trailing slash to the `location` prefix (e.g. `location /static/ { alias /var/www/static/; }`).",
	},
	{
		ID:          "NGX002",
		Name:        "proxy-pass-ssrf",
		Severity:    SeverityCritical,
		Category:    "ssrf",
		CWE:         "CWE-918",
		Title:       "Unvalidated client-controlled variable in proxy_pass enables SSRF",
		Description: "Interpolating `$arg_*`, `$http_*`, `$host`, or regex capture variables directly into the host portion of `proxy_pass` lets attackers proxy to internal services or cloud metadata endpoints.",
		Fix:         "Route `proxy_pass` only to fixed upstream blocks or validated `map` allowlists.",
	},
	{
		ID:          "NGX003",
		Name:        "http-response-splitting",
		Severity:    SeverityCritical,
		Category:    "injection",
		CWE:         "CWE-113",
		Title:       "Decoded $uri or $document_uri in return/rewrite/add_header enables CRLF injection",
		Description: "Nginx's `$uri` and `$document_uri` are URL-decoded and can contain `%0d%0a` (CRLF) characters, allowing HTTP response splitting when interpolated into headers or redirects.",
		Fix:         "Use `$request_uri` instead of `$uri`/`$document_uri` in `return`, `rewrite`, and `add_header`.",
	},
	{
		ID:          "NGX004",
		Name:        "proxy-ssl-verify-off",
		Severity:    SeverityCritical,
		Category:    "tls",
		CWE:         "CWE-295",
		Title:       "proxy_ssl_verify off disables upstream TLS certificate verification",
		Description: "Disabling `proxy_ssl_verify` on HTTPS upstreams allows man-in-the-middle attacks against backend traffic.",
		Fix:         "Set `proxy_ssl_verify on;` and configure `proxy_ssl_trusted_certificate`.",
	},
	{
		ID:          "NGX005",
		Name:        "weak-ssl-protocol-or-cipher",
		Severity:    SeverityHigh,
		Category:    "tls",
		CWE:         "CWE-327",
		Title:       "Deprecated SSL/TLS protocol or weak cipher suite enabled",
		Description: "SSLv2, SSLv3, TLSv1, TLSv1.1, and ciphers like RC4, MD5, DES, 3DES, NULL, or EXPORT are cryptographically broken.",
		Fix:         "Set `ssl_protocols TLSv1.2 TLSv1.3;` and use modern AEAD ciphers.",
	},
	{
		ID:          "NGX006",
		Name:        "add-header-inheritance-drop",
		Severity:    SeverityHigh,
		Category:    "headers",
		CWE:         "CWE-693",
		Title:       "Nested add_header silently drops parent server/http security headers",
		Description: "In Nginx, defining any `add_header` inside a `location` block discards ALL `add_header` directives inherited from its enclosing `server` or `http` block.",
		Fix:         "Repeat required security headers (HSTS, X-Content-Type-Options, CSP) in the nested `location` block or move them into a shared `include` snippet.",
	},
	{
		ID:          "NGX007",
		Name:        "autoindex-enabled",
		Severity:    SeverityHigh,
		Category:    "disclosure",
		CWE:         "CWE-200",
		Title:       "autoindex on exposes directory listings",
		Description: "Enabling `autoindex on;` allows visitors to enumerate all files in the served directory.",
		Fix:         "Set `autoindex off;` (or remove `autoindex on;`).",
	},
	{
		ID:          "NGX008",
		Name:        "permissive-cors",
		Severity:    SeverityHigh,
		Category:    "headers",
		CWE:         "CWE-942",
		Title:       "Wildcard CORS `*` or reflected `$http_origin` with credentials",
		Description: "Setting Access-Control-Allow-Origin to `*` or reflecting `$http_origin` directly lets arbitrary origins read authenticated responses.",
		Fix:         "Validate `$http_origin` against a strict `map` allowlist before setting Access-Control-Allow-Origin.",
	},
	{
		ID:          "NGX009",
		Name:        "server-tokens-enabled",
		Severity:    SeverityHigh,
		Category:    "disclosure",
		CWE:         "CWE-200",
		Title:       "server_tokens not disabled (leaks exact Nginx version)",
		Description: "Leaving `server_tokens on` (the Nginx default) exposes the exact Nginx version in response headers and error pages.",
		Fix:         "Set `server_tokens off;` in the `http` or `server` block.",
	},
	{
		ID:          "NGX010",
		Name:        "plaintext-http-without-redirect",
		Severity:    SeverityMedium,
		Category:    "tls",
		CWE:         "CWE-319",
		Title:       "Plaintext port 80 server block does not redirect to HTTPS",
		Description: "Serving application traffic directly on `listen 80` without redirecting to `https://` exposes sessions to downgrade attacks.",
		Fix:         "Redirect port 80 traffic with `return 301 https://$host$request_uri;`.",
	},
	{
		ID:          "NGX011",
		Name:        "missing-security-headers-or-always",
		Severity:    SeverityMedium,
		Category:    "headers",
		CWE:         "CWE-693",
		Title:       "Missing core security headers or add_header omits `always` flag",
		Description: "Without `always`, Nginx omits security headers on 4xx/5xx error responses, and missing HSTS/XCTO/CSP weakens browser defenses.",
		Fix:         "Add HSTS, X-Content-Type-Options, and X-Frame-Options/CSP with the `always` parameter.",
	},
	{
		ID:          "NGX012",
		Name:        "unbounded-client-body-size",
		Severity:    SeverityMedium,
		Category:    "dos",
		CWE:         "CWE-400",
		Title:       "client_max_body_size 0 disables upload size limits",
		Description: "Setting `client_max_body_size 0;` disables request body size checks, allowing unbounded upload DoS.",
		Fix:         "Set an explicit limit such as `client_max_body_size 10m;`.",
	},
	{
		ID:          "NGX013",
		Name:        "merge-slashes-off-or-exposed-dotfiles",
		Severity:    SeverityMedium,
		Category:    "access-control",
		CWE:         "CWE-284",
		Title:       "merge_slashes off or static root server missing hidden dotfile deny rule",
		Description: "`merge_slashes off;` can bypass prefix location security checks via `//`, and static `root` servers without a `location ~ /\\.` deny rule risk exposing `.git` or `.env`.",
		Fix:         "Keep `merge_slashes on` and add `location ~ /\\. { deny all; }` to static file servers.",
	},
	{
		ID:          "NGX014",
		Name:        "access-log-disabled",
		Severity:    SeverityLow,
		Category:    "logging",
		CWE:         "CWE-778",
		Title:       "Server block disables access_log off",
		Description: "Turning off access logging at the server level blinds incident response and anomaly detection.",
		Fix:         "Enable structured access logging on production `server` blocks (limit `access_log off;` to health-check locations only).",
	},
}

var ruleByID = func() map[string]Rule {
	m := make(map[string]Rule, len(Rules))
	for _, r := range Rules {
		m[r.ID] = r
	}
	return m
}()

// GetRule returns a rule definition by ID.
func GetRule(id string) (Rule, bool) {
	r, ok := ruleByID[id]
	return r, ok
}
