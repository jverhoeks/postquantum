package deps

import (
	"bufio"
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
)

// Dep is one library version pinned in a lockfile.
type Dep struct {
	Eco     string // go, npm, pypi, cargo
	Name    string
	Version string
	File    string
}

// Runtime is a language runtime version a project asks for.
type Runtime struct {
	Eco     string // go, node
	Version string
	File    string
	// From says where the version came from: the go line, engines.node,
	// .nvmrc. A range keeps its text here and its floor in Version.
	From string
	// Off lists godebug settings that turn PQ key exchange off.
	Off []string
}

const maxLine = 1 << 20

func scanner(b []byte) *bufio.Scanner {
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64*1024), maxLine)
	return sc
}

// parseGoMod reads the go line, require lines and godebug lines.
func parseGoMod(b []byte, file string) (*Runtime, []Dep) {
	var rt *Runtime
	var deps []Dep
	var off []string
	block := ""
	sc := scanner(b)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.Index(line, "//"); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if block != "" {
			if f[0] == ")" {
				block = ""
				continue
			}
			f = append([]string{block}, f...)
		} else if len(f) == 2 && f[1] == "(" {
			block = f[0]
			continue
		}
		switch f[0] {
		case "go":
			if len(f) >= 2 {
				rt = &Runtime{Eco: "go", Version: f[1], File: file, From: "go line"}
			}
		case "require":
			if len(f) >= 3 {
				deps = append(deps, Dep{"go", f[1], f[2], file})
			}
		case "godebug":
			for _, kv := range f[1:] {
				if pqOff(kv) {
					off = append(off, kv)
				}
			}
		}
	}
	if rt != nil {
		rt.Off = off
	} else if len(off) > 0 {
		rt = &Runtime{Eco: "go", File: file, From: "go line", Off: off}
	}
	return rt, deps
}

// pqOff reports a godebug setting that disables post-quantum TLS groups:
// tlsmlkem=0 and friends, or default=go1.23 and older, which restores the
// pre-1.24 defaults.
func pqOff(kv string) bool {
	kv = strings.TrimSpace(kv)
	switch kv {
	case "tlsmlkem=0", "tlssecpmlkem=0", "tlskyber=0":
		return true
	}
	if v, ok := strings.CutPrefix(kv, "default=go"); ok {
		return compareVersions(v, "1.24") < 0
	}
	return false
}

// parsePackageLock reads npm lockfile v1 (dependencies tree) and v2/v3
// (flat packages map keyed by node_modules path).
func parsePackageLock(b []byte, file string) []Dep {
	var doc struct {
		Packages map[string]struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Link    bool   `json:"link"`
		} `json:"packages"`
		Dependencies map[string]json.RawMessage `json:"dependencies"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return nil
	}
	var deps []Dep
	if len(doc.Packages) > 0 {
		for key, p := range doc.Packages {
			i := strings.LastIndex(key, "node_modules/")
			if i < 0 || p.Link || p.Version == "" {
				continue
			}
			name := key[i+len("node_modules/"):]
			if p.Name != "" {
				name = p.Name
			}
			deps = append(deps, Dep{"npm", name, p.Version, file})
		}
		return deps
	}
	var walk func(m map[string]json.RawMessage, depth int)
	walk = func(m map[string]json.RawMessage, depth int) {
		if depth > 64 {
			return
		}
		for name, raw := range m {
			var d struct {
				Version      string                     `json:"version"`
				Dependencies map[string]json.RawMessage `json:"dependencies"`
			}
			if json.Unmarshal(raw, &d) != nil {
				continue
			}
			if d.Version != "" && !strings.Contains(d.Version, ":") {
				deps = append(deps, Dep{"npm", name, d.Version, file})
			}
			walk(d.Dependencies, depth+1)
		}
	}
	walk(doc.Dependencies, 0)
	return deps
}

// parsePackageJSON reads engines.node.
func parsePackageJSON(b []byte, file string) *Runtime {
	var doc struct {
		Engines map[string]string `json:"engines"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return nil
	}
	r, ok := doc.Engines["node"]
	if !ok {
		return nil
	}
	v := rangeFloor(r)
	if v == "" {
		return nil
	}
	return &Runtime{Eco: "node", Version: v, File: file, From: "engines.node " + clip(r, 40)}
}

var floorRe = regexp.MustCompile(`(?:^|[\s|])(?:>=|>|\^|~|=)?\s*v?(\d+(?:\.\d+){0,2})`)

// rangeFloor is the lowest version a semver range allows: ">=18.0.0" and
// "^20 || >=22" give 18.0.0 and 20. An upper bound alone gives "".
func rangeFloor(r string) string {
	low := ""
	for _, part := range strings.Split(r, "||") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "<") {
			continue
		}
		m := floorRe.FindStringSubmatch(part)
		if m == nil {
			continue
		}
		if low == "" || compareVersions(m[1], low) < 0 {
			low = m[1]
		}
	}
	return low
}

// parseNodeVersion reads .nvmrc or .node-version: "v22.20.0" or "24".
// Aliases such as lts/* are skipped.
func parseNodeVersion(b []byte, file, from string) *Runtime {
	sc := scanner(b)
	for sc.Scan() {
		s := strings.TrimSpace(sc.Text())
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		s = strings.TrimPrefix(s, "v")
		if s == "" || s[0] < '0' || s[0] > '9' {
			return nil
		}
		return &Runtime{Eco: "node", Version: s, File: file, From: from}
	}
	return nil
}

// parseTOMLPackages reads [[package]] name and version pairs, the shape of
// Cargo.lock, poetry.lock and uv.lock.
func parseTOMLPackages(b []byte, file, eco string) []Dep {
	var deps []Dep
	in := false
	var name, ver string
	flush := func() {
		if in && name != "" && ver != "" {
			deps = append(deps, Dep{eco, name, ver, file})
		}
		name, ver = "", ""
	}
	sc := scanner(b)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "[") {
			flush()
			in = line == "[[package]]"
			continue
		}
		if !in {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if len(v) < 2 || v[0] != '"' {
			continue
		}
		if j := strings.IndexByte(v[1:], '"'); j >= 0 {
			v = v[1 : 1+j]
		} else {
			continue
		}
		switch k {
		case "name":
			name = v
		case "version":
			ver = v
		}
	}
	flush()
	return deps
}

// parsePipfileLock reads the default and develop sections.
func parsePipfileLock(b []byte, file string) []Dep {
	var doc map[string]json.RawMessage
	if json.Unmarshal(b, &doc) != nil {
		return nil
	}
	var deps []Dep
	for _, sec := range []string{"default", "develop"} {
		var m map[string]struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(doc[sec], &m) != nil {
			continue
		}
		for name, p := range m {
			if v, ok := strings.CutPrefix(p.Version, "=="); ok {
				deps = append(deps, Dep{"pypi", name, v, file})
			}
		}
	}
	return deps
}

var reqRe = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([0-9][A-Za-z0-9.!+_-]*)`)

// parseRequirements reads pinned name==version lines. Ranges are skipped:
// without a lock there is no single version to grade.
func parseRequirements(b []byte, file string) []Dep {
	var deps []Dep
	sc := scanner(b)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == '-' {
			continue
		}
		if m := reqRe.FindStringSubmatch(line); m != nil {
			deps = append(deps, Dep{"pypi", m[1], m[2], file})
		}
	}
	return deps
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
