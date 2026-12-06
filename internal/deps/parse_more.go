package deps

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"io"
	"regexp"
	"strings"
)

// PHP: composer.lock pins packages; composer.json and composer.lock carry
// the PHP version constraint.

func parseComposerLock(b []byte, file string) (*Runtime, []Dep) {
	var doc struct {
		Packages    []struct{ Name, Version string } `json:"packages"`
		PackagesDev []struct{ Name, Version string } `json:"packages-dev"`
		Platform    json.RawMessage                  `json:"platform"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return nil, nil
	}
	var deps []Dep
	for _, p := range append(doc.Packages, doc.PackagesDev...) {
		if p.Name != "" && p.Version != "" {
			deps = append(deps, Dep{"composer", strings.ToLower(p.Name), p.Version, file})
		}
	}
	var plat map[string]string
	_ = json.Unmarshal(doc.Platform, &plat)
	return phpRuntime(plat["php"], file, "composer.lock platform"), deps
}

func parseComposerJSON(b []byte, file string) *Runtime {
	var doc struct {
		Require map[string]string `json:"require"`
		Config  struct {
			Platform map[string]string `json:"platform"`
		} `json:"config"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return nil
	}
	if v := doc.Config.Platform["php"]; v != "" {
		return phpRuntime(v, file, "config.platform.php")
	}
	return phpRuntime(doc.Require["php"], file, "require.php")
}

func phpRuntime(constraint, file, from string) *Runtime {
	v := rangeFloor(strings.ReplaceAll(constraint, "|", "||"))
	if v == "" {
		return nil
	}
	return &Runtime{Eco: "php", Version: v, File: file, From: from + " " + clip(constraint, 40)}
}

// .NET: packages.lock.json pins packages per target framework; project
// files and Directory.Packages.props declare PackageReference versions and
// the target framework; global.json pins the SDK.

func parseNuGetLock(b []byte, file string) (*Runtime, []Dep) {
	var doc struct {
		Dependencies map[string]map[string]struct {
			Resolved string `json:"resolved"`
		} `json:"dependencies"`
	}
	if json.Unmarshal(b, &doc) != nil {
		return nil, nil
	}
	var deps []Dep
	var rt *Runtime
	for tfm, pkgs := range doc.Dependencies {
		if v := tfmVersion(tfm); v != "" && (rt == nil || compareVersions(v, rt.Version) < 0) {
			rt = &Runtime{Eco: "dotnet", Version: v, File: file, From: "target " + clip(tfm, 30)}
		}
		for name, p := range pkgs {
			if p.Resolved != "" {
				deps = append(deps, Dep{"nuget", strings.ToLower(name), p.Resolved, file})
			}
		}
	}
	return rt, deps
}

var tfmRe = regexp.MustCompile(`^net(\d+\.\d+)(?:-[a-z]+[\d.]*)?$`)

// tfmVersion turns net8.0 or net10.0-windows into 8.0 or 10.0. The old
// .NET Framework names (net48) and netstandard give "".
func tfmVersion(tfm string) string {
	m := tfmRe.FindStringSubmatch(strings.ToLower(strings.TrimSpace(tfm)))
	if m == nil {
		return ""
	}
	return m[1]
}

// parseMSBuild reads PackageReference and PackageVersion items and the
// TargetFramework(s) from a .csproj, .fsproj, .vbproj or .props file.
// Versions that are MSBuild properties ($(X)) are skipped.
func parseMSBuild(b []byte, file string) (*Runtime, []Dep) {
	dec := xml.NewDecoder(bytes.NewReader(b))
	dec.Strict = false
	var deps []Dep
	var rt *Runtime
	var cur string // element whose text we want
	var item *Dep
	for depth := 0; ; {
		tok, err := dec.Token()
		if err == io.EOF || err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth++
			if depth > 64 {
				return rt, deps
			}
			name := t.Name.Local
			switch name {
			case "PackageReference", "PackageVersion":
				d := Dep{Eco: "nuget", File: file}
				for _, a := range t.Attr {
					switch a.Name.Local {
					case "Include":
						d.Name = strings.ToLower(strings.TrimSpace(a.Value))
					case "Version", "VersionOverride":
						d.Version = strings.Trim(strings.TrimSpace(a.Value), "[]()")
					}
				}
				item = &d
			case "Version":
				if item != nil {
					cur = "Version"
				}
			case "TargetFramework", "TargetFrameworks":
				cur = "tfm"
			}
		case xml.CharData:
			s := strings.TrimSpace(string(t))
			switch cur {
			case "Version":
				item.Version = strings.Trim(s, "[]()")
			case "tfm":
				for _, tfm := range strings.Split(s, ";") {
					if v := tfmVersion(tfm); v != "" && (rt == nil || compareVersions(v, rt.Version) < 0) {
						rt = &Runtime{Eco: "dotnet", Version: v, File: file, From: "TargetFramework " + clip(strings.TrimSpace(tfm), 30)}
					}
				}
			}
		case xml.EndElement:
			depth--
			switch t.Name.Local {
			case "PackageReference", "PackageVersion":
				if item != nil && item.Name != "" && item.Version != "" && !strings.Contains(item.Version, "$(") {
					if i := strings.IndexByte(item.Version, ','); i >= 0 {
						item.Version = strings.TrimSpace(item.Version[:i])
					}
					if item.Version != "" {
						deps = append(deps, *item)
					}
				}
				item = nil
			}
			cur = ""
		}
	}
	return rt, deps
}

func parseGlobalJSON(b []byte, file string) *Runtime {
	var doc struct {
		SDK struct {
			Version string `json:"version"`
		} `json:"sdk"`
	}
	if json.Unmarshal(b, &doc) != nil || doc.SDK.Version == "" {
		return nil
	}
	p := strings.SplitN(doc.SDK.Version, ".", 3)
	if len(p) < 2 {
		return nil
	}
	return &Runtime{Eco: "dotnet", Version: p[0] + "." + p[1], File: file, From: "global.json sdk " + clip(doc.SDK.Version, 20)}
}

// Java: gradle.lockfile pins resolved versions; pom.xml, build.gradle and
// libs.versions.toml declare them. .java-version and .sdkmanrc pin the JDK.

func parseGradleLock(b []byte, file string) []Dep {
	var deps []Dep
	sc := scanner(b)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || strings.HasPrefix(line, "empty=") {
			continue
		}
		coord, _, _ := strings.Cut(line, "=")
		p := strings.Split(coord, ":")
		if len(p) == 3 && p[2] != "" {
			deps = append(deps, Dep{"maven", p[0] + ":" + p[1], p[2], file})
		}
	}
	return deps
}

// parsePOM reads dependencies with a literal or ${property} version and
// the Java release from maven.compiler.release, maven.compiler.source or
// java.version. Versions from a parent or BOM are not resolved.
func parsePOM(b []byte, file string) (*Runtime, []Dep) {
	dec := xml.NewDecoder(bytes.NewReader(b))
	dec.Strict = false
	props := map[string]string{}
	type coord struct{ g, a, v string }
	var found []coord
	var stack []string
	var cur *coord
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if len(stack) > 64 {
				return nil, nil
			}
			stack = append(stack, t.Name.Local)
			if t.Name.Local == "dependency" || t.Name.Local == "plugin" {
				cur = &coord{}
			}
		case xml.CharData:
			if len(stack) < 2 {
				continue
			}
			s := strings.TrimSpace(string(t))
			el, parent := stack[len(stack)-1], stack[len(stack)-2]
			switch {
			case parent == "properties":
				props[el] = s
			case cur != nil && (parent == "dependency" || parent == "plugin"):
				switch el {
				case "groupId":
					cur.g = s
				case "artifactId":
					cur.a = s
				case "version":
					cur.v = s
				}
			}
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			if (t.Name.Local == "dependency" || t.Name.Local == "plugin") && cur != nil {
				found = append(found, *cur)
				cur = nil
			}
		}
	}
	var deps []Dep
	for _, c := range found {
		v := c.v
		if strings.HasPrefix(v, "${") && strings.HasSuffix(v, "}") {
			v = props[v[2:len(v)-1]]
		}
		v = strings.Trim(v, "[]()")
		if c.g == "" || c.a == "" || v == "" || strings.Contains(v, "${") {
			continue
		}
		if i := strings.IndexByte(v, ','); i >= 0 {
			v = v[:i]
		}
		deps = append(deps, Dep{"maven", c.g + ":" + c.a, v, file})
	}
	var rt *Runtime
	for _, k := range []string{"maven.compiler.release", "maven.compiler.target", "maven.compiler.source", "java.version"} {
		if v := props[k]; v != "" && !strings.Contains(v, "${") {
			rt = &Runtime{Eco: "java", Version: strings.TrimPrefix(v, "1."), File: file, From: k}
			break
		}
	}
	return rt, deps
}

var gradleCoord = regexp.MustCompile(`["']([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+):([0-9][A-Za-z0-9_.+-]*)["']`)
var gradleToolchain = regexp.MustCompile(`JavaLanguageVersion\.of\(\s*(\d+)\s*\)|(?:sourceCompatibility|targetCompatibility|jvmTarget)\s*=\s*(?:JavaVersion\.VERSION_|["']?)(?:1[._])?(\d+)`)

// parseGradleBuild reads "group:artifact:version" strings and the Java
// toolchain from build.gradle or build.gradle.kts.
func parseGradleBuild(b []byte, file string) (*Runtime, []Dep) {
	var deps []Dep
	for _, m := range gradleCoord.FindAllSubmatch(b, 5000) {
		deps = append(deps, Dep{"maven", string(m[1]) + ":" + string(m[2]), string(m[3]), file})
	}
	var rt *Runtime
	if m := gradleToolchain.FindSubmatch(b); m != nil {
		v := string(m[1])
		if v == "" {
			v = string(m[2])
		}
		rt = &Runtime{Eco: "java", Version: v, File: file, From: "gradle toolchain"}
	}
	return rt, deps
}

// parseVersionCatalog reads gradle/libs.versions.toml.
func parseVersionCatalog(b []byte, file string) []Dep {
	versions := map[string]string{}
	var deps []Dep
	section := ""
	modRe := regexp.MustCompile(`module\s*=\s*"([^":]+):([^"]+)"`)
	groupRe := regexp.MustCompile(`group\s*=\s*"([^"]+)"\s*,\s*name\s*=\s*"([^"]+)"`)
	refRe := regexp.MustCompile(`version\.ref\s*=\s*"([^"]+)"`)
	verRe := regexp.MustCompile(`version\s*=\s*"([^"]+)"`)
	sc := scanner(b)
	type lib struct{ coord, ver, ref string }
	var libs []lib
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.Trim(line, "[] ")
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch section {
		case "versions":
			if len(v) >= 2 && v[0] == '"' {
				versions[k] = strings.Trim(v, `"`)
			}
		case "libraries", "plugins":
			if len(v) >= 2 && v[0] == '"' {
				p := strings.Split(strings.Trim(v, `"`), ":")
				if len(p) == 3 {
					libs = append(libs, lib{p[0] + ":" + p[1], p[2], ""})
				}
				continue
			}
			var l lib
			if m := modRe.FindStringSubmatch(v); m != nil {
				l.coord = m[1] + ":" + m[2]
			} else if m := groupRe.FindStringSubmatch(v); m != nil {
				l.coord = m[1] + ":" + m[2]
			}
			if m := refRe.FindStringSubmatch(v); m != nil {
				l.ref = m[1]
			} else if m := verRe.FindStringSubmatch(v); m != nil {
				l.ver = m[1]
			}
			if l.coord != "" {
				libs = append(libs, l)
			}
		}
	}
	for _, l := range libs {
		v := l.ver
		if l.ref != "" {
			v = versions[l.ref]
		}
		if v != "" {
			deps = append(deps, Dep{"maven", l.coord, v, file})
		}
	}
	return deps
}

// parseJavaVersion reads .java-version ("21", "17.0.9") or .sdkmanrc
// ("java=21.0.2-tem").
func parseJavaVersion(b []byte, file, name string) *Runtime {
	sc := scanner(b)
	for sc.Scan() {
		s := strings.TrimSpace(sc.Text())
		if s == "" || s[0] == '#' {
			continue
		}
		if name == ".sdkmanrc" {
			v, ok := strings.CutPrefix(s, "java=")
			if !ok {
				continue
			}
			s = v
		}
		s = strings.TrimPrefix(s, "1.")
		if s == "" || s[0] < '0' || s[0] > '9' {
			return nil
		}
		return &Runtime{Eco: "java", Version: s, File: file, From: name}
	}
	return nil
}
