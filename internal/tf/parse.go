package tf

import (
	"strings"
	"unicode"
)

// Attr is one assignment inside a Terraform resource.
type Attr struct {
	Key     string
	Value   string
	Literal bool
	Line    int
}

// Resource is a resource or data block.
type Resource struct {
	Kind    string // resource or data
	Type    string
	Name    string
	Line    int
	Attrs   []Attr
	Snippet string
}

// Parse pulls resource and data blocks out of one HCL file.
// It is a scanner, not a full HCL evaluator. Interpolations stay as text
// and are marked non-literal.
func Parse(src string) []Resource {
	p := &parser{s: src, line: 1}
	var out []Resource
	for p.i < len(p.s) {
		p.skipTrivia()
		if p.i >= len(p.s) {
			break
		}
		if p.s[p.i] == '"' {
			p.quoted()
			continue
		}
		if strings.HasPrefix(p.s[p.i:], "<<") {
			p.skipHeredoc()
			continue
		}
		if p.keyword("resource") || p.keyword("data") {
			kind := "resource"
			if strings.HasPrefix(p.s[p.startWord:], "data") {
				kind = "data"
			}
			if r, ok := p.resource(kind); ok {
				out = append(out, r)
				continue
			}
		}
		p.bump()
	}
	return out
}

type parser struct {
	s         string
	i         int
	line      int
	startWord int
}

func (p *parser) resource(kind string) (Resource, bool) {
	line := p.line
	p.skipTrivia()
	typ, ok := p.quoted()
	if !ok {
		return Resource{}, false
	}
	p.skipTrivia()
	name, ok := p.quoted()
	if !ok {
		return Resource{}, false
	}
	p.skipTrivia()
	if p.i >= len(p.s) || p.s[p.i] != '{' {
		return Resource{}, false
	}
	bodyStart := p.i
	attrs := p.block()
	bodyEnd := p.i
	snip := p.s[bodyStart:bodyEnd]
	if len(snip) > 1200 {
		snip = snip[:1200] + "\n..."
	}
	return Resource{Kind: kind, Type: typ, Name: name, Line: line, Attrs: attrs, Snippet: snip}, true
}

// block consumes a { ... } and returns assignments at any nesting depth.
func (p *parser) block() []Attr {
	var attrs []Attr
	if p.i < len(p.s) && p.s[p.i] == '{' {
		p.bump()
	}
	for p.i < len(p.s) {
		p.skipTrivia()
		if p.i >= len(p.s) {
			break
		}
		if p.s[p.i] == '}' {
			p.bump()
			break
		}
		if p.s[p.i] == '{' {
			attrs = append(attrs, p.block()...)
			continue
		}
		keyLine := p.line
		key := p.ident()
		if key == "" {
			p.bump()
			continue
		}
		p.skipSpacesSameLine()
		if p.i < len(p.s) && p.s[p.i] == '=' {
			p.bump()
			p.skipSpacesSameLine()
			val, lit := p.value()
			attrs = append(attrs, Attr{Key: key, Value: val, Literal: lit, Line: keyLine})
			continue
		}
		if p.i < len(p.s) && p.s[p.i] == '{' {
			attrs = append(attrs, p.block()...)
			continue
		}
	}
	return attrs
}

func (p *parser) value() (string, bool) {
	if p.i >= len(p.s) {
		return "", false
	}
	if p.s[p.i] == '"' {
		s, ok := p.quoted()
		return s, ok
	}
	if strings.HasPrefix(p.s[p.i:], "<<") {
		p.skipHeredoc()
		return "", false
	}
	start := p.i
	for p.i < len(p.s) && p.s[p.i] != '\n' && p.s[p.i] != '#' {
		p.bump()
	}
	return strings.TrimSpace(p.s[start:p.i]), false
}

func (p *parser) quoted() (string, bool) {
	if p.i >= len(p.s) || p.s[p.i] != '"' {
		return "", false
	}
	p.bump()
	start := p.i
	for p.i < len(p.s) {
		if p.s[p.i] == '\\' && p.i+1 < len(p.s) {
			p.bump()
			p.bump()
			continue
		}
		if p.s[p.i] == '"' {
			s := p.s[start:p.i]
			p.bump()
			return s, true
		}
		p.bump()
	}
	return "", false
}

func (p *parser) ident() string {
	start := p.i
	if p.i >= len(p.s) || !isIdentStart(p.s[p.i]) {
		return ""
	}
	for p.i < len(p.s) && isIdent(p.s[p.i]) {
		p.bump()
	}
	return p.s[start:p.i]
}

func (p *parser) keyword(word string) bool {
	if p.i+len(word) > len(p.s) || p.s[p.i:p.i+len(word)] != word {
		return false
	}
	after := p.i + len(word)
	if after < len(p.s) && isIdent(p.s[after]) {
		return false
	}
	if p.i > 0 && isIdent(p.s[p.i-1]) {
		return false
	}
	p.startWord = p.i
	p.i += len(word)
	p.line += strings.Count(word, "\n")
	return true
}

func (p *parser) skipTrivia() {
	for p.i < len(p.s) {
		p.skipSpaces()
		if p.i+1 < len(p.s) && p.s[p.i] == '/' && p.s[p.i+1] == '/' {
			for p.i < len(p.s) && p.s[p.i] != '\n' {
				p.bump()
			}
			continue
		}
		if p.i < len(p.s) && p.s[p.i] == '#' {
			for p.i < len(p.s) && p.s[p.i] != '\n' {
				p.bump()
			}
			continue
		}
		if p.i+1 < len(p.s) && p.s[p.i] == '/' && p.s[p.i+1] == '*' {
			p.bump()
			p.bump()
			for p.i+1 < len(p.s) && !(p.s[p.i] == '*' && p.s[p.i+1] == '/') {
				p.bump()
			}
			if p.i+1 < len(p.s) {
				p.bump()
				p.bump()
			}
			continue
		}
		break
	}
}

func (p *parser) skipSpaces() {
	for p.i < len(p.s) && unicode.IsSpace(rune(p.s[p.i])) {
		p.bump()
	}
}

func (p *parser) skipSpacesSameLine() {
	for p.i < len(p.s) && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.bump()
	}
}

func (p *parser) skipHeredoc() {
	// <<EOF or <<-EOF
	p.i += 2
	if p.i < len(p.s) && p.s[p.i] == '-' {
		p.i++
	}
	start := p.i
	for p.i < len(p.s) && isIdent(p.s[p.i]) {
		p.i++
	}
	marker := p.s[start:p.i]
	for p.i < len(p.s) {
		if p.s[p.i] == '\n' {
			p.bump()
			j := p.i
			for j < len(p.s) && (p.s[j] == ' ' || p.s[j] == '\t') {
				j++
			}
			if strings.HasPrefix(p.s[j:], marker) {
				p.i = j + len(marker)
				return
			}
			continue
		}
		p.bump()
	}
}

func (p *parser) bump() {
	if p.i < len(p.s) {
		if p.s[p.i] == '\n' {
			p.line++
		}
		p.i++
	}
}

func isIdentStart(b byte) bool {
	return b == '_' || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isIdent(b byte) bool {
	return isIdentStart(b) || (b >= '0' && b <= '9') || b == '-'
}
