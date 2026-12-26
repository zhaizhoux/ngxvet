package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/zhaizhoux/ngxvet/internal/analyzer"
	"github.com/zhaizhoux/ngxvet/internal/report"
)

const version = "0.1.0"

const demoNginx = `http {
    server_tokens on;
    client_max_body_size 0;
    merge_slashes off;

    server {
        listen 80;
        server_name app.example.com;
        root /var/www/app;
        access_log off;

        ssl_protocols TLSv1 TLSv1.2;
        add_header Strict-Transport-Security "max-age=31536000";
        add_header Access-Control-Allow-Origin "*";

        location /static {
            alias /var/www/static/;
            autoindex on;
            add_header Cache-Control "public";
        }

        location /proxy {
            proxy_pass http://$arg_target/api;
            proxy_ssl_verify off;
        }

        location /redir {
            return 302 https://example.com$uri;
        }
    }
}
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ngxvet", flag.ContinueOnError)
	fs.SetOutput(stderr)

	format := fs.String("format", "table", "Output format: table, json, sarif")
	failOn := fs.String("fail-on", "high", "Exit 1 on findings at or above severity: critical, high, medium, low, none")
	ignore := fs.String("ignore", "", "Comma-separated rule IDs to ignore (e.g. NGX013,NGX014)")
	listRules := fs.Bool("list-rules", false, "Print all built-in rules and exit")
	demo := fs.Bool("demo", false, "Run against a built-in insecure sample nginx.conf")
	showVersion := fs.Bool("version", false, "Print version and exit")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "ngxvet %s — Zero-dependency static security linter for Nginx configurations\n\n", version)
		fmt.Fprintf(stderr, "Usage:\n  ngxvet [flags] [file|dir|- ...]\n\nFlags:\n")
		fs.PrintDefaults()
		fmt.Fprintf(stderr, "\nExamples:\n  ngxvet --demo\n  ngxvet /etc/nginx/nginx.conf\n  ngxvet --format sarif --fail-on medium ./deploy/nginx/\n  cat nginx.conf | ngxvet -\n")
	}

	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *showVersion {
		fmt.Fprintf(stdout, "ngxvet %s\n", version)
		return 0
	}

	if *listRules {
		for _, r := range analyzer.Rules {
			cwe := r.CWE
			if cwe == "" {
				cwe = "-"
			}
			fmt.Fprintf(stdout, "%-6s %-8s %-14s %-8s %s\n", r.ID, strings.ToUpper(string(r.Severity)), r.Category, cwe, r.Title)
		}
		return 0
	}

	sev, ok := parseSeverity(*failOn)
	if !ok {
		fmt.Fprintf(stderr, "error: invalid --fail-on value %q (expected critical, high, medium, low, or none)\n", *failOn)
		return 2
	}

	ignoreMap := make(map[string]bool)
	for _, id := range strings.Split(*ignore, ",") {
		id = strings.ToUpper(strings.TrimSpace(id))
		if id != "" {
			ignoreMap[id] = true
		}
	}
	opts := analyzer.Options{Ignore: ignoreMap}

	var res analyzer.Result
	var err error

	switch {
	case *demo:
		res = analyzer.AnalyzeContent("demo/nginx.conf", demoNginx, opts)
	case fs.NArg() == 1 && fs.Arg(0) == "-":
		data, readErr := io.ReadAll(stdin)
		if readErr != nil {
			fmt.Fprintf(stderr, "error reading stdin: %v\n", readErr)
			return 2
		}
		res = analyzer.AnalyzeContent("stdin/nginx.conf", string(data), opts)
	default:
		paths := fs.Args()
		if len(paths) == 0 {
			paths = []string{"."}
		}
		res, err = analyzer.AnalyzePaths(paths, opts)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
	}

	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "table":
		err = report.WriteTable(stdout, res)
	case "json":
		err = report.WriteJSON(stdout, res)
	case "sarif":
		err = report.WriteSARIF(stdout, res, version)
	default:
		fmt.Fprintf(stderr, "error: unsupported --format %q (expected table, json, or sarif)\n", *format)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "error writing output: %v\n", err)
		return 2
	}

	if res.ShouldFail(sev) {
		return 1
	}
	return 0
}

func parseSeverity(s string) (analyzer.Severity, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return analyzer.SeverityCritical, true
	case "high":
		return analyzer.SeverityHigh, true
	case "medium":
		return analyzer.SeverityMedium, true
	case "low":
		return analyzer.SeverityLow, true
	case "none":
		return "", true
	default:
		return "", false
	}
}
