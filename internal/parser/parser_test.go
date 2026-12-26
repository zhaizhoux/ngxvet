package parser

import "testing"

func TestParseNginxNestedBlocksAndIgnores(t *testing.T) {
	src := `
# ngxvet:ignore-file NGX014
http {
    server_tokens off;
    server {
        listen 443 ssl;
        location /static {
            alias /var/www/static/; # ngxvet:ignore NGX001
        }
    }
}
`
	cfg := Parse("nginx.conf", src)
	if !cfg.FileIgnores["NGX014"] {
		t.Fatalf("expected file ignore NGX014")
	}
	if len(cfg.Directives) != 1 || cfg.Directives[0].Name != "http" {
		t.Fatalf("expected http root block, got %+v", cfg.Directives)
	}
	srv := cfg.Directives[0].Children[1]
	if srv.Name != "server" || len(srv.Children) != 2 {
		t.Fatalf("unexpected server block: %+v", srv)
	}
	loc := srv.Children[1]
	if loc.Name != "location" || loc.Args[0] != "/static" || len(loc.Children) != 1 {
		t.Fatalf("unexpected location block: %+v", loc)
	}
	if !cfg.LineIgnores[8]["NGX001"] {
		t.Fatalf("expected line 8 ignore NGX001, got %v", cfg.LineIgnores)
	}
}
