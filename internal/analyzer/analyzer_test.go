package analyzer

import (
	"os"
	"path/filepath"
	"testing"
)

func hasRule(findings []Finding, id string) bool {
	for _, f := range findings {
		if f.RuleID == id {
			return true
		}
	}
	return false
}

func TestHardenedNginxZeroFindings(t *testing.T) {
	conf := `
http {
    server_tokens off;
    client_max_body_size 10m;

    server {
        listen 80;
        server_name example.com;
        return 301 https://$host$request_uri;
    }

    server {
        listen 443 ssl;
        server_name example.com;
        root /var/www/app/public;
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_ciphers HIGH:!aNULL:!MD5:!RC4;

        add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
        add_header X-Content-Type-Options "nosniff" always;
        add_header X-Frame-Options "DENY" always;

        location ~ /\. {
            deny all;
        }

        location /static/ {
            alias /var/www/static/;
        }

        location /api/ {
            proxy_pass https://backend_pool;
            proxy_ssl_verify on;
        }
    }
}
`
	res := AnalyzeContent("nginx.conf", conf, Options{})
	if len(res.Findings) != 0 {
		t.Fatalf("expected 0 findings for hardened nginx.conf, got %d: %+v", len(res.Findings), res.Findings)
	}
}

func TestInsecureNginxTriggersAll14Rules(t *testing.T) {
	conf := `
http {
    server_tokens on;
    client_max_body_size 0;
    merge_slashes off;

    server {
        listen 80;
        server_name app.example.com;
        root /var/www/app;
        access_log off;

        ssl_protocols TLSv1 TLSv1.2;
        ssl_ciphers HIGH:RC4-SHA;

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
	res := AnalyzeContent("nginx.conf", conf, Options{})
	want := []string{
		"NGX001", "NGX002", "NGX003", "NGX004", "NGX005", "NGX006", "NGX007",
		"NGX008", "NGX009", "NGX010", "NGX011", "NGX012", "NGX013", "NGX014",
	}
	for _, id := range want {
		if !hasRule(res.Findings, id) {
			t.Errorf("expected rule %s to trigger; findings=%+v", id, res.Findings)
		}
	}
}

func TestInlineIgnoreAndDirDiscovery(t *testing.T) {
	dir := t.TempDir()
	conf := `
# ngxvet:ignore-file NGX009,NGX010,NGX011,NGX013
server {
    listen 80;
    autoindex on; # ngxvet:ignore NGX007
}
`
	if err := os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := AnalyzePaths([]string{dir}, Options{})
	if err != nil {
		t.Fatalf("AnalyzePaths: %v", err)
	}
	if res.FilesScanned != 1 || len(res.Findings) != 0 {
		t.Fatalf("expected 1 file & 0 findings after ignores, got %+v", res)
	}
}
