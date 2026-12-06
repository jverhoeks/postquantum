package deps

import (
	"context"
	"path"
	"strings"
	"testing"
)

func has(t *testing.T, deps []Dep, eco, name, ver string) {
	t.Helper()
	for _, d := range deps {
		if d.Eco == eco && d.Name == name && d.Version == ver {
			return
		}
	}
	t.Errorf("missing %s %s %s in %+v", eco, name, ver, deps)
}

func TestParseComposer(t *testing.T) {
	rt, deps := parseComposerLock([]byte(`{"packages":[{"name":"phpseclib/phpseclib","version":"3.0.40"}],
		"packages-dev":[{"name":"Foo/Bar","version":"v1.2.0"}],"platform":{"php":">=8.1"}}`), "composer.lock")
	has(t, deps, "composer", "phpseclib/phpseclib", "3.0.40")
	has(t, deps, "composer", "foo/bar", "v1.2.0")
	if rt == nil || rt.Eco != "php" || rt.Version != "8.1" {
		t.Errorf("runtime %+v", rt)
	}
	rt = parseComposerJSON([]byte(`{"require":{"php":"^8.2|^8.3"}}`), "composer.json")
	if rt == nil || rt.Version != "8.2" {
		t.Errorf("composer.json runtime %+v", rt)
	}
	rt = parseComposerJSON([]byte(`{"require":{"php":"^8.0"},"config":{"platform":{"php":"8.4.1"}}}`), "composer.json")
	if rt == nil || rt.Version != "8.4.1" {
		t.Errorf("platform runtime %+v", rt)
	}
}

func TestParseNuGet(t *testing.T) {
	rt, deps := parseNuGetLock([]byte(`{"version":1,"dependencies":{
		"net8.0":{"BouncyCastle.Cryptography":{"type":"Direct","resolved":"2.5.1"}},
		"net10.0":{"SSH.NET":{"type":"Direct","resolved":"2025.0.0"}}}}`), "packages.lock.json")
	has(t, deps, "nuget", "bouncycastle.cryptography", "2.5.1")
	has(t, deps, "nuget", "ssh.net", "2025.0.0")
	if rt == nil || rt.Eco != "dotnet" || rt.Version != "8.0" {
		t.Errorf("runtime %+v", rt)
	}
	rt, deps = parseMSBuild([]byte(`<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><TargetFrameworks>net48;net9.0;net10.0-windows</TargetFrameworks></PropertyGroup>
  <ItemGroup>
    <PackageReference Include="BouncyCastle.Cryptography" Version="[2.6.0, 3.0)" />
    <PackageReference Include="Renci.SshNet"><Version>2024.2.0</Version></PackageReference>
    <PackageReference Include="Prop" Version="$(PropVersion)" />
    <PackageReference Include="NoVersion" />
  </ItemGroup>
</Project>`), "app.csproj")
	has(t, deps, "nuget", "bouncycastle.cryptography", "2.6.0")
	has(t, deps, "nuget", "renci.sshnet", "2024.2.0")
	if len(deps) != 2 {
		t.Errorf("want 2 deps, got %+v", deps)
	}
	if rt == nil || rt.Version != "9.0" {
		t.Errorf("runtime %+v", rt)
	}
	if v := tfmVersion("net48"); v != "" {
		t.Errorf("net48 gave %q", v)
	}
	rt = parseGlobalJSON([]byte(`{"sdk":{"version":"10.0.100"}}`), "global.json")
	if rt == nil || rt.Version != "10.0" {
		t.Errorf("global.json %+v", rt)
	}
}

func TestParseJava(t *testing.T) {
	deps := parseGradleLock([]byte("# comment\norg.bouncycastle:bcprov-jdk18on:1.80=runtimeClasspath\nempty=\n"), "gradle.lockfile")
	has(t, deps, "maven", "org.bouncycastle:bcprov-jdk18on", "1.80")

	rt, deps := parsePOM([]byte(`<project>
  <properties><bc.version>1.81</bc.version><maven.compiler.release>17</maven.compiler.release></properties>
  <dependencies>
    <dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>${bc.version}</version></dependency>
    <dependency><groupId>org.apache.sshd</groupId><artifactId>sshd-core</artifactId><version>2.15.0</version></dependency>
    <dependency><groupId>x</groupId><artifactId>managed</artifactId></dependency>
  </dependencies>
</project>`), "pom.xml")
	has(t, deps, "maven", "org.bouncycastle:bcprov-jdk18on", "1.81")
	has(t, deps, "maven", "org.apache.sshd:sshd-core", "2.15.0")
	if len(deps) != 2 {
		t.Errorf("want 2 deps, got %+v", deps)
	}
	if rt == nil || rt.Eco != "java" || rt.Version != "17" {
		t.Errorf("pom runtime %+v", rt)
	}

	rt, deps = parseGradleBuild([]byte(`java { toolchain { languageVersion = JavaLanguageVersion.of(21) } }
dependencies { implementation("com.github.mwiede:jsch:0.2.20") }`), "build.gradle.kts")
	has(t, deps, "maven", "com.github.mwiede:jsch", "0.2.20")
	if rt == nil || rt.Version != "21" {
		t.Errorf("gradle runtime %+v", rt)
	}
	_, deps = parseGradleBuild([]byte(`sourceCompatibility = JavaVersion.VERSION_1_8`), "build.gradle")
	if len(deps) != 0 {
		t.Errorf("deps %+v", deps)
	}

	deps = parseVersionCatalog([]byte(`[versions]
bc = "1.82"
[libraries]
bcprov = { module = "org.bouncycastle:bcprov-jdk18on", version.ref = "bc" }
sshd = { group = "org.apache.sshd", name = "sshd-core", version = "2.16.0" }
jsch = "com.github.mwiede:jsch:0.2.21"
`), "gradle/libs.versions.toml")
	has(t, deps, "maven", "org.bouncycastle:bcprov-jdk18on", "1.82")
	has(t, deps, "maven", "org.apache.sshd:sshd-core", "2.16.0")
	has(t, deps, "maven", "com.github.mwiede:jsch", "0.2.21")

	if rt := parseJavaVersion([]byte("java=21.0.2-tem\n"), ".sdkmanrc", ".sdkmanrc"); rt == nil || rt.Version != "21.0.2-tem" {
		t.Errorf("sdkmanrc %+v", rt)
	}
	if rt := parseJavaVersion([]byte("1.8\n"), ".java-version", ".java-version"); rt == nil || rt.Version != "8" {
		t.Errorf(".java-version %+v", rt)
	}
}

// Every pattern handed to the sparse checkout must be a file kind() reads,
// or a git-URL scan would fetch files it then ignores (or miss some).
func TestPatternsMatchKind(t *testing.T) {
	examples := map[string]string{"requirements*.txt": "requirements-dev.txt", "*.csproj": "App.csproj",
		"*.fsproj": "App.fsproj", "*.vbproj": "App.vbproj"}
	for _, p := range Patterns() {
		name := p
		if e, ok := examples[p]; ok {
			name = e
		}
		if ok, _ := path.Match(p, name); !ok {
			t.Errorf("example %q does not match %q", name, p)
		}
		if kind(name) == "" {
			t.Errorf("pattern %q: kind(%q) is empty", p, name)
		}
	}
}

func TestScanJVMDotnetPHP(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "java/gradle.lockfile", "org.bouncycastle:bcprov-jdk18on:1.78.1=runtimeClasspath\norg.bouncycastle:bcprov-jdk15on:1.70=runtimeClasspath\norg.apache.sshd:sshd-core:2.15.0=runtimeClasspath\n")
	write(t, dir, "java/.java-version", "21\n")
	write(t, dir, "java/pom.xml", `<project><properties><maven.compiler.release>17</maven.compiler.release></properties></project>`)
	write(t, dir, "net/App.csproj", `<Project><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>
<ItemGroup><PackageReference Include="BouncyCastle.Cryptography" Version="2.5.1" /><PackageReference Include="Renci.SshNet" Version="1.0.0" /></ItemGroup></Project>`)
	write(t, dir, "php/composer.lock", `{"packages":[{"name":"paragonie/sodium_compat","version":"v1.25.0"},{"name":"phpseclib/phpseclib","version":"3.0.59"},{"name":"web-token/jwt-framework","version":"4.2.10"}],"platform":{"php":"^8.2"}}`)
	rep, err := Scan(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"maven org.bouncycastle:bcprov-jdk18on": "watch",
		"maven org.bouncycastle:bcprov-jdk15on": "watch",
		"maven org.apache.sshd:sshd-core":       "ok",
		"nuget bouncycastle.cryptography":       "ok",
		"nuget renci.sshnet":                    "watch",
		"dotnet dotnet":                         "watch",
		"composer paragonie/sodium_compat":      "ok",
		"composer phpseclib/phpseclib":          "info",
		"composer web-token/jwt-framework":      "watch",
		"php php":                               "info",
	}
	for k, lvl := range want {
		eco, name, _ := strings.Cut(k, " ")
		if r := find(t, rep, eco, name); r.Level != lvl {
			t.Errorf("%s: level %s, want %s (%s)", k, r.Level, lvl, r.Detail)
		}
	}
	// The JDK pin (21 → newest 21.x: APIs, classical TLS) is watch; the
	// pom compile target is info.
	var pin, target bool
	for _, r := range rep.Results {
		if r.Eco == "java" && r.Level == "watch" && strings.Contains(r.Detail, ".java-version") {
			pin = true
		}
		if r.Eco == "java" && r.Level == "info" && strings.Contains(r.Detail, "compile target") {
			target = true
		}
	}
	if !pin || !target {
		t.Errorf("java runtime results: pin %v target %v", pin, target)
	}
}

func TestGradeJava(t *testing.T) {
	for v, lvl := range map[string]string{"27": "ok", "25.0.5": "ok", "25.0.4": "watch", "26.0.2": "watch", "11": "watch", "21.0.2-tem": "watch"} {
		if r := gradeJava(Runtime{Eco: "java", Version: v, From: ".java-version"}); r.Level != lvl {
			t.Errorf("%s: %s, want %s", v, r.Level, lvl)
		}
	}
}
