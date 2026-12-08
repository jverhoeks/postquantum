package deps

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.2.3", "1.2.3", 0},
		{"v0.38.0", "v0.37.9", 1},
		{"1.10", "1.9", 1},
		{"0.16.0.1", "0.16.0.2", -1},
		{"0.16.0", "0.16.0.2", -1},
		{"48.0.0rc1", "48.0.0", -1},
		{"2.0.0-beta.1", "2.0.0", -1},
		{"1.0.0.post1", "1.0.0", 0},
		{"1!2.0", "2.0", 0},
		{"1.2.3+local", "1.2.3", 0},
		{"v0.0.0-20240101120000-abcdefabcdef", "v0.0.0", 0},
		{"v1.5.1-0.20240101120000-abcdefabcdef", "v1.5.1", 0},
		{"1.24", "1.24.0", 0},
		{"0.23.27", "0.23.22", 1},
	} {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Errorf("compare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestNormalizePy(t *testing.T) {
	if got := normalizePy("PyOpenSSL"); got != "pyopenssl" {
		t.Fatal(got)
	}
	if got := normalizePy("liboqs_python"); got != "liboqs-python" {
		t.Fatal(got)
	}
	if got := normalizePy("a.._-b"); got != "a-b" {
		t.Fatal(got)
	}
}

func TestRangeFloor(t *testing.T) {
	for in, want := range map[string]string{
		">=18.0.0":      "18.0.0",
		"^20 || >=22":   "20",
		">= 22.20.0":    "22.20.0",
		"<20":           "",
		"24.x":          "24",
		"~24.7.1":       "24.7.1",
		"22 || 24.7":    "22",
		">=24.7 <26":    "24.7",
		">18":           "18",
		"lts/*":         "",
		"v24.8.0":       "24.8.0",
		"^22.20 || ^24": "22.20",
	} {
		if got := rangeFloor(in); got != want {
			t.Errorf("rangeFloor(%q) = %q, want %q", in, got, want)
		}
	}
}

func write(t *testing.T, dir, name, body string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func find(t *testing.T, rep Report, eco, name string) Result {
	t.Helper()
	for _, r := range rep.Results {
		if r.Eco == eco && r.Name == name {
			return r
		}
	}
	t.Fatalf("no result for %s %s in %+v", eco, name, rep.Results)
	return Result{}
}

func TestScan(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "svc/go.mod", `module example.com/svc

go 1.22

godebug tlsmlkem=0

require (
	golang.org/x/crypto v0.31.0 // indirect
	github.com/cloudflare/circl v1.6.1
)
require github.com/open-quantum-safe/liboqs-go v0.12.0
`)
	write(t, dir, "web/package-lock.json", `{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "web"},
    "node_modules/@noble/post-quantum": {"version": "0.5.2"},
    "node_modules/a/node_modules/node-forge": {"version": "1.3.1"},
    "node_modules/mlkem": {"version": "2.1.0"}
  }
}`)
	write(t, dir, "web/package.json", `{"engines": {"node": ">=20"}}`)
	write(t, dir, "old/package-lock.json", `{"lockfileVersion": 1, "dependencies": {
	  "jose": {"version": "6.1.3", "dependencies": {"crystals-kyber": {"version": "5.1.0"}}}}}`)
	write(t, dir, "edge/.nvmrc", "v24.8.0\n")
	write(t, dir, "rs/Cargo.lock", `version = 4

[[package]]
name = "rustls"
version = "0.23.31"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "ring"
version = "0.17.14"

[[package]]
name = "pqcrypto-kyber"
version = "0.8.1"
`)
	write(t, dir, "py/poetry.lock", `[[package]]
name = "cryptography"
version = "46.0.3"

[package.dependencies]
cffi = ">=1.14"

[[package]]
name = "paramiko"
version = "5.1.0"
`)
	write(t, dir, "py/requirements-dev.txt", "liboqs_python==0.16.0.1 ; python_version >= '3.10'\nrequests>=2\n-r base.txt\npycryptodome[extra] == 4.6.0  # signing\n")
	write(t, dir, "py2/Pipfile.lock", `{"default": {"asyncssh": {"version": "==2.24.0"}, "cryptography": {"version": "==48.0.1"}}, "develop": {}}`)
	// Skipped: a vendored lockfile must not be read.
	write(t, dir, "web/node_modules/x/package-lock.json", `{"packages": {"node_modules/node-forge": {"version": "0.1.0"}}}`)

	rep, err := Scan(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range rep.Files {
		if strings.Contains(f, "node_modules") {
			t.Fatalf("read %s", f)
		}
	}
	cases := []struct {
		eco, name, level, need string
	}{
		{"go", "go", "watch", "1.24"},
		{"go", "godebug", "watch", "remove"},
		{"go", "golang.org/x/crypto", "watch", "v0.38.0"},
		{"go", "github.com/cloudflare/circl", "ok", ""},
		{"go", "github.com/open-quantum-safe/liboqs-go", "info", ""},
		{"npm", "@noble/post-quantum", "ok", ""},
		{"npm", "node-forge", "info", ""},
		{"npm", "mlkem", "watch", "2.3.0"},
		{"npm", "jose", "ok", ""},
		{"npm", "crystals-kyber", "watch", "replace"},
		{"cargo", "rustls", "watch", "aws-lc-rs provider"},
		{"cargo", "ring", "info", ""},
		{"cargo", "pqcrypto-kyber", "watch", "replace"},
		{"pypi", "cryptography", "watch", "48.0.0"},
		{"pypi", "paramiko", "watch", "cryptography 48.0.0"},
		{"pypi", "liboqs_python", "warn", "0.16.0.2"},
		{"pypi", "pycryptodome", "ok", ""},
		{"pypi", "asyncssh", "ok", ""},
	}
	for _, c := range cases {
		r := find(t, rep, c.eco, c.name)
		if r.Level != c.level || r.Need != c.need {
			t.Errorf("%s %s: level %q need %q, want %q %q (%s)", c.eco, c.name, r.Level, r.Need, c.level, c.need, r.Detail)
		}
		if r.Source == "" || !strings.HasPrefix(r.Source, "https://") {
			t.Errorf("%s %s has no source", c.eco, c.name)
		}
	}
	rustls := find(t, rep, "cargo", "rustls")
	if !strings.Contains(rustls.Detail, "P-384:") || !strings.Contains(rustls.Detail, "SECP384R1") {
		t.Errorf("rustls P-384 note: %s", rustls.Detail)
	}
	mlkem := find(t, rep, "npm", "mlkem")
	if strings.Contains(mlkem.Detail, "P-384:") {
		t.Errorf("pure ML-KEM crate should not get a P-384 note: %s", mlkem.Detail)
	}
	if goLine := find(t, rep, "go", "go"); !strings.Contains(goLine.Detail, "CurveP384") {
		t.Errorf("go runtime P-384 note: %s", goLine.Detail)
	}
	var nodes []Result
	for _, r := range rep.Results {
		if r.Eco == "node" {
			nodes = append(nodes, r)
		}
	}
	if len(nodes) != 2 {
		t.Fatalf("node results %+v", nodes)
	}
	for _, n := range nodes {
		if n.Version == "24.8.0" && (n.Level != "ok" || !strings.Contains(n.Detail, "SLH-DSA")) {
			t.Errorf("node 24.8.0: %+v", n)
		}
		if n.Version == "20" && (n.Level != "watch" || n.Need != "24.7.0") {
			t.Errorf("engines >=20: %+v", n)
		}
	}
}

func TestGodebugDefault(t *testing.T) {
	rt, _ := parseGoMod([]byte("go 1.25\ngodebug (\n\tdefault=go1.21\n\tpanicnil=1\n)\n"), "go.mod")
	if rt == nil || len(rt.Off) != 1 || rt.Off[0] != "default=go1.21" {
		t.Fatalf("%+v", rt)
	}
	if pqOff("default=go1.24") {
		t.Fatal("default=go1.24 keeps ML-KEM on")
	}
}

func TestCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dir := t.TempDir()
	write(t, dir, "a/go.mod", "go 1.24\n")
	if _, err := Scan(ctx, dir); err == nil {
		t.Fatal("cancelled scan returned no error")
	}
}

func TestGoModern(t *testing.T) {
	rt, deps := parseGoMod([]byte("module m\n\ngo 1.27.0\ntoolchain go1.27.3\nrequire golang.org/x/crypto v0.45.0\n"), "go.mod")
	if rt == nil || rt.Version != "1.27.0" || len(deps) != 1 {
		t.Fatalf("%+v %+v", rt, deps)
	}
	r := gradeGo(*rt)
	if len(r) != 1 || r[0].Level != "ok" || !strings.Contains(r[0].Detail, "crypto/mldsa") {
		t.Fatalf("%+v", r)
	}
}

func TestNodeMajorOnly(t *testing.T) {
	if r := gradeNode(Runtime{Eco: "node", Version: "24", From: ".nvmrc"}); r.Level != "ok" {
		t.Fatalf("nvmrc 24: %+v", r)
	}
	if r := gradeNode(Runtime{Eco: "node", Version: "24", From: "engines.node >=24"}); r.Level != "watch" {
		t.Fatalf("engines >=24 floor is 24.0.0: %+v", r)
	}
	if r := gradeNode(Runtime{Eco: "node", Version: "22.20.0", From: ".nvmrc"}); r.Level != "ok" || !strings.Contains(r.Detail, "no ML-KEM") {
		t.Fatalf("22.20: %+v", r)
	}
	if r := gradeNode(Runtime{Eco: "node", Version: "23.11.0", From: ".nvmrc"}); r.Level != "watch" {
		t.Fatalf("23: %+v", r)
	}
}

func TestRustlsWithAWS(t *testing.T) {
	deps := parseTOMLPackages([]byte("[[package]]\nname = \"rustls\"\nversion = \"0.23.31\"\n[[package]]\nname = \"aws-lc-rs\"\nversion = \"1.14.0\"\n[[package]]\nname = \"ring\"\nversion = \"0.17.14\"\n"), "Cargo.lock", "cargo")
	out := gradeDeps(deps, map[string][]Dep{"Cargo.lock": deps})
	for _, r := range out {
		if r.Name == "rustls" && r.Level != "ok" {
			t.Fatalf("rustls with aws-lc-rs: %+v", r)
		}
	}
}

func TestWrongOQS(t *testing.T) {
	deps := parseRequirements([]byte("oqs==0.10.0\n"), "requirements.txt")
	out := gradeDeps(deps, nil)
	if len(out) != 1 || out[0].Level != "info" || !strings.Contains(out[0].Detail, "liboqs-python") {
		t.Fatalf("%+v", out)
	}
}

func TestRulesComplete(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range rules {
		k := r.Eco + " " + r.Name
		if seen[k] {
			t.Errorf("duplicate rule %s", k)
		}
		seen[k] = true
		if !strings.HasPrefix(r.Source, "https://") {
			t.Errorf("%s: no https source", k)
		}
		if r.Eco == "pypi" && normalizePy(r.Name) != r.Name {
			t.Errorf("%s: name not PEP 503 normalised", k)
		}
		kinds := 0
		for _, set := range []bool{r.Need != "", r.NoPQ != "", r.Wrong != "", r.Need == "" && r.Backend != ""} {
			if set {
				kinds++
			}
		}
		if kinds != 1 {
			t.Errorf("%s: set exactly one of Need, NoPQ, Wrong, or Backend alone", k)
		}
		if r.Need != "" && stepText(r.Steps, r.Need) == "post-quantum support" {
			t.Errorf("%s: Need %s has no matching step", k, r.Need)
		}
		for i := 1; i < len(r.Steps); i++ {
			if compareVersions(r.Steps[i-1].Min, r.Steps[i].Min) >= 0 {
				t.Errorf("%s: steps out of order", k)
			}
		}
	}
}

func FuzzParsers(f *testing.F) {
	f.Add([]byte("go 1.24\nrequire (\n\tx v1\n)\ngodebug tlsmlkem=0\n"))
	f.Add([]byte(`{"packages":{"node_modules/a":{"version":"1"}},"dependencies":{"b":{"version":"2"}}}`))
	f.Add([]byte("[[package]]\nname = \"rustls\"\nversion = \"0.23.1\"\n"))
	f.Add([]byte(`{"default":{"x":{"version":"==1"}}}`))
	f.Add([]byte("a==1\n-r x\nb[c] === 2.0 ; os_name=='nt'\n"))
	f.Add([]byte(`{"engines":{"node":"^22.20 || >=24"}}`))
	f.Add([]byte(`{"packages":[{"name":"a/b","version":"1"}],"platform":{"php":"^8.1|^8.2"},"require":{"php":">=8"}}`))
	f.Add([]byte(`{"dependencies":{"net8.0":{"A":{"resolved":"1.0"}}},"sdk":{"version":"10.0.100"}}`))
	f.Add([]byte(`<Project><PropertyGroup><TargetFramework>net9.0</TargetFramework></PropertyGroup><ItemGroup><PackageReference Include="A" Version="[1,2)"/><PackageVersion Include="B"><Version>3</Version></PackageVersion></ItemGroup></Project>`))
	f.Add([]byte(`<project><properties><v>1</v><java.version>1.8</java.version></properties><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>${v}</version></dependency></dependencies></project>`))
	f.Add([]byte("g:a:1=runtimeClasspath\nempty=\n"))
	f.Add([]byte("[versions]\nx = \"1\"\n[libraries]\na = { module = \"g:a\", version.ref = \"x\" }\nb = \"g:b:2\"\n"))
	f.Add([]byte(`implementation("g:a:1.0") JavaLanguageVersion.of(17) java=21.0.2-tem`))
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, name := range []string{"go.mod", "package-lock.json", "package.json", ".nvmrc", "Cargo.lock", "uv.lock", "Pipfile.lock", "requirements.txt",
			"composer.lock", "composer.json", "packages.lock.json", "App.csproj", "global.json",
			"gradle.lockfile", "pom.xml", "build.gradle.kts", "libs.versions.toml", ".java-version", ".sdkmanrc"} {
			rt, ds := parseFile(name, b, name)
			if rt != nil {
				_ = gradeRuntime(*rt)
			}
			byFile := map[string][]Dep{name: ds}
			for _, r := range gradeDeps(ds, byFile) {
				if r.Level == "" || r.Source == "" {
					t.Fatalf("%s: %+v", name, r)
				}
			}
		}
	})
}
