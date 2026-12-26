package parser

import "strings"

// Directive represents an Nginx directive (`name arg1 arg2;`) or block (`name arg1 { ... }`).
type Directive struct {
	Name     string
	Args     []string
	Line     int
	Children []*Directive
}

// Config represents a parsed Nginx configuration file with exact line numbers and ignore directives.
type Config struct {
	File        string
	Directives  []*Directive
	FileIgnores map[string]bool
	LineIgnores map[int]map[string]bool
}

type tok struct {
	val   string
	line  int
	punct bool
}

// Parse parses an Nginx configuration file into a recursive Directive AST.
func Parse(file, src string) *Config {
	cfg := &Config{
		File:        file,
		FileIgnores: make(map[string]bool),
		LineIgnores: make(map[int]map[string]bool),
	}
	toks := lex(src, cfg)
	p := &ngxParser{toks: toks}
	cfg.Directives = p.parseBlock(false)
	return cfg
}

func lex(src string, cfg *Config) []tok {
	src = strings.ReplaceAll(src, "\r\n", "\n")
	var out []tok
	line := 1
	n := len(src)

	for i := 0; i < n; {
		c := src[i]
		if c == '\n' {
			line++
			i++
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' {
			i++
			continue
		}
		if c == '#' {
			start := i + 1
			for i < n && src[i] != '\n' {
				i++
			}
			parseIgnoreComment(src[start:i], line, cfg)
			continue
		}
		if c == ';' || c == '{' || c == '}' {
			out = append(out, tok{val: string(c), line: line, punct: true})
			i++
			continue
		}
		if c == '"' || c == '\'' {
			quote := c
			startLine := line
			i++
			var sb strings.Builder
			for i < n {
				if src[i] == '\n' {
					line++
				}
				if src[i] == '\\' && i+1 < n {
					sb.WriteByte(src[i+1])
					i += 2
					continue
				}
				if src[i] == quote {
					i++
					break
				}
				sb.WriteByte(src[i])
				i++
			}
			out = append(out, tok{val: sb.String(), line: startLine})
			continue
		}
		startLine := line
		var sb strings.Builder
		for i < n {
			ch := src[i]
			if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == ';' || ch == '{' || ch == '}' || ch == '#' {
				break
			}
			if ch == '\\' && i+1 < n {
				sb.WriteByte(ch)
				sb.WriteByte(src[i+1])
				i += 2
				continue
			}
			sb.WriteByte(ch)
			i++
		}
		out = append(out, tok{val: sb.String(), line: startLine})
	}
	return out
}

func parseIgnoreComment(comment string, line int, cfg *Config) {
	lower := strings.ToLower(comment)
	const filePrefix = "ngxvet:ignore-file"
	const linePrefix = "ngxvet:ignore"

	if idx := strings.Index(lower, filePrefix); idx >= 0 {
		for _, id := range parseRuleList(comment[idx+len(filePrefix):]) {
			cfg.FileIgnores[id] = true
		}
		return
	}
	if idx := strings.Index(lower, linePrefix); idx >= 0 {
		ids := parseRuleList(comment[idx+len(linePrefix):])
		if len(ids) == 0 {
			ids = []string{"*"}
		}
		if cfg.LineIgnores[line] == nil {
			cfg.LineIgnores[line] = make(map[string]bool)
		}
		for _, id := range ids {
			cfg.LineIgnores[line][id] = true
		}
	}
}

func parseRuleList(raw string) []string {
	raw = strings.TrimLeft(raw, ":= ")
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	})
	var out []string
	for _, p := range parts {
		p = strings.ToUpper(strings.TrimSpace(p))
		if strings.HasPrefix(p, "NGX") || p == "*" {
			out = append(out, p)
		}
	}
	return out
}

type ngxParser struct {
	toks []tok
	pos  int
}

func (p *ngxParser) parseBlock(stopOnClose bool) []*Directive {
	var dirs []*Directive
	for p.pos < len(p.toks) {
		t := p.toks[p.pos]
		if t.punct && t.val == "}" {
			p.pos++
			if stopOnClose {
				return dirs
			}
			continue
		}
		if t.punct && t.val == ";" {
			p.pos++
			continue
		}
		d := &Directive{Name: t.val, Line: t.line}
		p.pos++
		for p.pos < len(p.toks) {
			nt := p.toks[p.pos]
			if nt.punct && nt.val == ";" {
				p.pos++
				break
			}
			if nt.punct && nt.val == "{" {
				p.pos++
				d.Children = p.parseBlock(true)
				break
			}
			if nt.punct && nt.val == "}" {
				break
			}
			d.Args = append(d.Args, nt.val)
			p.pos++
		}
		dirs = append(dirs, d)
	}
	return dirs
}
