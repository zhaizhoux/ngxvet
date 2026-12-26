package analyzer

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/zhaizhoux/ngxvet/internal/parser"
)

// Options controls rule suppression.
type Options struct {
	Ignore map[string]bool
}

// Result aggregates findings across all scanned Nginx configuration files.
type Result struct {
	FilesScanned   int       `json:"files_scanned"`
	ServersScanned int       `json:"servers_scanned"`
	Findings       []Finding `json:"findings"`
}

// Summary counts findings by severity.
type Summary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Total    int `json:"total"`
}

// Summarize counts findings by severity.
func (r Result) Summarize() Summary {
	var s Summary
	for _, f := range r.Findings {
		switch f.Severity {
		case SeverityCritical:
			s.Critical++
		case SeverityHigh:
			s.High++
		case SeverityMedium:
			s.Medium++
		case SeverityLow:
			s.Low++
		}
		s.Total++
	}
	return s
}

// ShouldFail reports whether any finding meets or exceeds failOn.
func (r Result) ShouldFail(failOn Severity) bool {
	threshold := SeverityRank(failOn)
	if threshold == 0 {
		return false
	}
	for _, f := range r.Findings {
		if SeverityRank(f.Severity) >= threshold {
			return true
		}
	}
	return false
}

// IsNginxFile reports whether path looks like an Nginx configuration file.
func IsNginxFile(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	if base == "nginx.conf" || strings.HasSuffix(base, ".nginx") || strings.HasSuffix(base, ".nginx.conf") {
		return true
	}
	if strings.HasSuffix(base, ".conf") {
		dir := strings.ToLower(filepath.ToSlash(filepath.Dir(path)))
		return strings.Contains(dir, "nginx") || strings.Contains(dir, "conf.d") || strings.Contains(dir, "sites-")
	}
	return false
}

// AnalyzePaths scans files and directories recursively for Nginx config files.
func AnalyzePaths(paths []string, opts Options) (Result, error) {
	var files []string
	seen := make(map[string]bool)

	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return Result{}, err
		}
		if !info.IsDir() {
			if !seen[p] {
				seen[p] = true
				files = append(files, p)
			}
			continue
		}
		err = filepath.WalkDir(p, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == "node_modules" || name == "vendor" {
					return filepath.SkipDir
				}
				return nil
			}
			if IsNginxFile(path) && !seen[path] {
				seen[path] = true
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			return Result{}, err
		}
	}

	sort.Strings(files)

	var res Result
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return Result{}, err
		}
		sub := AnalyzeContent(f, string(data), opts)
		res.FilesScanned += sub.FilesScanned
		res.ServersScanned += sub.ServersScanned
		res.Findings = append(res.Findings, sub.Findings...)
	}
	sortFindings(res.Findings)
	return res, nil
}

// AnalyzeContent parses and audits a single Nginx config string.
func AnalyzeContent(file, content string, opts Options) Result {
	cfg := parser.Parse(file, content)
	return AnalyzeConfig(cfg, opts)
}

var (
	ssrfProxyRe    = regexp.MustCompile(`(?i)^https?://[^/]*\$(arg_|http_|host|1|2|3|uri|request_uri|cookie_)`)
	decodedURIRe   = regexp.MustCompile(`\$(uri|document_uri)\b`)
	weakProtoRe    = regexp.MustCompile(`(?i)^(SSLv2|SSLv3|TLSv1|TLSv1\.0|TLSv1\.1)$`)
	weakCipherRe   = regexp.MustCompile(`(?i)(RC4|MD5|DES|3DES|NULL|EXPORT|aNULL|eNULL)`)
	dotfileDenyRe  = regexp.MustCompile(`(?i)(\\\/\\\.|/\.\*|/\\\.|\.(git|env|ht))`)
	secHeaderNames = map[string]bool{
		"strict-transport-security": true,
		"x-content-type-options":    true,
		"x-frame-options":           true,
		"content-security-policy":   true,
	}
)

// AnalyzeConfig runs all 14 Nginx security checks against a parsed config AST.
func AnalyzeConfig(cfg *parser.Config, opts Options) Result {
	var res Result
	res.FilesScanned = 1

	emit := func(ruleID string, line int, msg string) {
		if opts.Ignore[ruleID] || cfg.FileIgnores[ruleID] || cfg.FileIgnores["*"] {
			return
		}
		if li := cfg.LineIgnores[line]; li != nil && (li[ruleID] || li["*"]) {
			return
		}
		if li := cfg.LineIgnores[line-1]; li != nil && (li[ruleID] || li["*"]) {
			return
		}
		rule, ok := GetRule(ruleID)
		if !ok {
			return
		}
		res.Findings = append(res.Findings, Finding{
			RuleID:   rule.ID,
			RuleName: rule.Name,
			Severity: rule.Severity,
			Category: rule.Category,
			CWE:      rule.CWE,
			File:     cfg.File,
			Line:     line,
			Message:  msg,
			Fix:      rule.Fix,
		})
	}

	// Track whether http block already sets server_tokens off or security headers.
	httpServerTokensOff := false
	httpSecHeaders := make(map[string]bool)

	var walk func(dirs []*parser.Directive, parentName string, parentArgs []string, parentSecHeaders map[string]bool)
	walk = func(dirs []*parser.Directive, parentName string, parentArgs []string, parentSecHeaders map[string]bool) {
		// First pass for http/server scope metadata
		localSecHeaders := copyMap(parentSecHeaders)
		hasLocalAddHeader := false
		localHeaderNames := make(map[string]bool)

		for _, d := range dirs {
			switch d.Name {
			case "server_tokens":
				if len(d.Args) > 0 {
					v := strings.ToLower(d.Args[0])
					if v == "off" && parentName == "http" {
						httpServerTokensOff = true
					} else if v == "on" {
						emit("NGX009", d.Line, "`server_tokens on;` exposes exact Nginx version in headers and error pages")
					}
				}
			case "add_header":
				hasLocalAddHeader = true
				if len(d.Args) >= 2 {
					hn := strings.ToLower(d.Args[0])
					hv := d.Args[1]
					localHeaderNames[hn] = true
					if secHeaderNames[hn] {
						localSecHeaders[hn] = true
						if parentName == "http" {
							httpSecHeaders[hn] = true
						}
						// NGX011: check missing `always`
						if !hasArg(d.Args[2:], "always") {
							emit("NGX011", d.Line, fmt.Sprintf("Security header `add_header %s` omits `always` (dropped on 4xx/5xx responses)", d.Args[0]))
						}
					}
					// NGX003: CRLF splitting via $uri / $document_uri
					if decodedURIRe.MatchString(hv) {
						emit("NGX003", d.Line, fmt.Sprintf("`add_header %s` interpolates URL-decoded $uri/$document_uri (CRLF response splitting risk)", d.Args[0]))
					}
					// NGX008: Permissive CORS
					if hn == "access-control-allow-origin" {
						if strings.TrimSpace(hv) == "*" || strings.Contains(hv, "$http_origin") {
							emit("NGX008", d.Line, fmt.Sprintf("Permissive CORS `add_header Access-Control-Allow-Origin %s`", hv))
						}
					}
				}
			case "proxy_pass":
				if len(d.Args) > 0 && ssrfProxyRe.MatchString(d.Args[0]) {
					emit("NGX002", d.Line, fmt.Sprintf("`proxy_pass %s` interpolates client-controlled variable in upstream host (SSRF risk)", d.Args[0]))
				}
			case "proxy_ssl_verify":
				if len(d.Args) > 0 && strings.EqualFold(d.Args[0], "off") {
					emit("NGX004", d.Line, "`proxy_ssl_verify off;` disables upstream TLS certificate verification")
				}
			case "ssl_protocols":
				for _, p := range d.Args {
					if weakProtoRe.MatchString(p) {
						emit("NGX005", d.Line, fmt.Sprintf("`ssl_protocols` enables deprecated protocol %q", p))
					}
				}
			case "ssl_ciphers":
				for _, c := range d.Args {
					if weakCipherRe.MatchString(c) {
						// Ignore exclusions like !RC4 or !MD5
						for _, part := range strings.Split(c, ":") {
							if strings.HasPrefix(part, "!") || strings.HasPrefix(part, "-") {
								continue
							}
							if weakCipherRe.MatchString(part) {
								emit("NGX005", d.Line, fmt.Sprintf("`ssl_ciphers` includes weak cipher component %q", part))
								break
							}
						}
					}
				}
			case "autoindex":
				if len(d.Args) > 0 && strings.EqualFold(d.Args[0], "on") {
					emit("NGX007", d.Line, "`autoindex on;` exposes directory listings")
				}
			case "client_max_body_size":
				if len(d.Args) > 0 && strings.TrimSpace(d.Args[0]) == "0" {
					emit("NGX012", d.Line, "`client_max_body_size 0;` disables request body size limit (upload DoS risk)")
				}
			case "merge_slashes":
				if len(d.Args) > 0 && strings.EqualFold(d.Args[0], "off") {
					emit("NGX013", d.Line, "`merge_slashes off;` can bypass prefix location access controls")
				}
			case "return", "rewrite":
				joined := strings.Join(d.Args, " ")
				if decodedURIRe.MatchString(joined) {
					emit("NGX003", d.Line, fmt.Sprintf("`%s` uses URL-decoded $uri/$document_uri instead of $request_uri (CRLF injection risk)", d.Name))
				}
			case "alias":
				if parentName == "location" && len(d.Args) > 0 {
					locPath := locationPrefix(parentArgs)
					aliasPath := d.Args[0]
					if locPath != "" && !strings.HasSuffix(locPath, "/") && strings.HasSuffix(aliasPath, "/") {
						emit("NGX001", d.Line, fmt.Sprintf("Off-by-slash alias traversal: `location %s` lacks trailing `/` while `alias %s` ends with `/`", locPath, aliasPath))
					}
				}
			case "access_log":
				if parentName == "server" && len(d.Args) > 0 && strings.EqualFold(d.Args[0], "off") {
					emit("NGX014", d.Line, "Server block disables `access_log off;`")
				}
			}
		}

		// NGX006: Nested location defines add_header while parent had security headers that are now dropped!
		if parentName == "location" && hasLocalAddHeader && len(parentSecHeaders) > 0 {
			var dropped []string
			for sh := range parentSecHeaders {
				if !localHeaderNames[sh] {
					dropped = append(dropped, sh)
				}
			}
			sort.Strings(dropped)
			if len(dropped) > 0 {
				line := firstDirectiveLine(dirs, "add_header")
				emit("NGX006", line,
					fmt.Sprintf("`add_header` inside `location %s` silently drops inherited security header(s): %s",
						strings.Join(parentArgs, " "), strings.Join(dropped, ", ")))
			}
		}

		// Recurse into child blocks & run server-level summary checks
		for _, d := range dirs {
			if d.Name == "server" {
				res.ServersScanned++
				checkServerBlock(d, httpServerTokensOff, httpSecHeaders, emit)
				walk(d.Children, "server", d.Args, localSecHeaders)
				continue
			}
			if len(d.Children) > 0 {
				walk(d.Children, d.Name, d.Args, localSecHeaders)
			}
		}
	}

	walk(cfg.Directives, "", nil, map[string]bool{})
	sortFindings(res.Findings)
	return res
}

func checkServerBlock(srv *parser.Directive, httpTokensOff bool, httpSecHeaders map[string]bool, emit func(string, int, string)) {
	listensHTTPOnly := false
	listensSSL := false
	hasHTTPSRedirect := false
	serverTokensOff := httpTokensOff
	hasServerTokensOn := false
	hasRoot := false
	hasDotfileDeny := false
	secHeaders := copyMap(httpSecHeaders)

	for _, d := range srv.Children {
		switch d.Name {
		case "listen":
			joined := strings.ToLower(strings.Join(d.Args, " "))
			if strings.Contains(joined, "ssl") || strings.Contains(joined, "443") {
				listensSSL = true
			} else if strings.Contains(joined, "80") {
				listensHTTPOnly = true
			}
		case "return":
			joined := strings.ToLower(strings.Join(d.Args, " "))
			if strings.Contains(joined, "https://") {
				hasHTTPSRedirect = true
			}
		case "server_tokens":
			if len(d.Args) > 0 {
				if strings.EqualFold(d.Args[0], "off") {
					serverTokensOff = true
				} else if strings.EqualFold(d.Args[0], "on") {
					hasServerTokensOn = true
				}
			}
		case "root":
			hasRoot = true
		case "add_header":
			if len(d.Args) >= 2 {
				hn := strings.ToLower(d.Args[0])
				if secHeaderNames[hn] {
					secHeaders[hn] = true
				}
			}
		case "location":
			locSpec := strings.Join(d.Args, " ")
			if dotfileDenyRe.MatchString(locSpec) && containsDirective(d.Children, "deny", "all") {
				hasDotfileDeny = true
			}
			if locationPrefix(d.Args) == "/" {
				for _, ch := range d.Children {
					if ch.Name == "return" && strings.Contains(strings.ToLower(strings.Join(ch.Args, " ")), "https://") {
						hasHTTPSRedirect = true
					}
				}
			}
		}
	}

	if listensHTTPOnly && !listensSSL && !hasHTTPSRedirect {
		emit("NGX010", srv.Line, "Plaintext `listen 80` server block does not redirect to HTTPS")
	}
	if !serverTokensOff && !hasServerTokensOn {
		emit("NGX009", srv.Line, "Server block does not set `server_tokens off;` (defaults to exposing Nginx version)")
	}
	if !hasHTTPSRedirect || listensSSL {
		var missing []string
		if listensSSL && !secHeaders["strict-transport-security"] {
			missing = append(missing, "Strict-Transport-Security")
		}
		if !secHeaders["x-content-type-options"] {
			missing = append(missing, "X-Content-Type-Options")
		}
		if !secHeaders["x-frame-options"] && !secHeaders["content-security-policy"] {
			missing = append(missing, "X-Frame-Options/Content-Security-Policy")
		}
		if len(missing) > 0 {
			emit("NGX011", srv.Line, fmt.Sprintf("Server block is missing security headers: %s", strings.Join(missing, ", ")))
		}
	}
	if hasRoot && !hasDotfileDeny && !(listensHTTPOnly && hasHTTPSRedirect) {
		emit("NGX013", srv.Line, "Static `root` server block has no `location ~ /\\. { deny all; }` rule to protect hidden files (.git, .env)")
	}
}

func locationPrefix(args []string) string {
	if len(args) == 0 {
		return ""
	}
	// Skip regex locations (~, ~*, =)
	if len(args) >= 2 {
		mod := args[0]
		if mod == "~" || mod == "~*" || mod == "=" {
			return ""
		}
		if mod == "^~" {
			return args[1]
		}
	}
	return args[0]
}

func containsDirective(dirs []*parser.Directive, name, arg string) bool {
	for _, d := range dirs {
		if d.Name == name && hasArg(d.Args, arg) {
			return true
		}
	}
	return false
}

func hasArg(args []string, want string) bool {
	for _, a := range args {
		if strings.EqualFold(a, want) {
			return true
		}
	}
	return false
}

func firstDirectiveLine(dirs []*parser.Directive, name string) int {
	for _, d := range dirs {
		if d.Name == name {
			return d.Line
		}
	}
	return 1
}

func copyMap(m map[string]bool) map[string]bool {
	out := make(map[string]bool, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func sortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		ri, rj := SeverityRank(findings[i].Severity), SeverityRank(findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		return findings[i].RuleID < findings[j].RuleID
	})
}
