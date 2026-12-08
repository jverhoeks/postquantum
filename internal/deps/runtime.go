package deps

import (
	"strconv"
	"strings"
)

const (
	p384Go     = " P-384: crypto/elliptic.P384 and tls.CurveP384 are in every graded Go. They are not a default TLS key share; set CurvePreferences. Go 1.26 adds the SecP384r1MLKEM1024 hybrid."
	p384Node   = " P-384: secp384r1 (prime384v1) is in crypto and in tls ecdhCurve. The default is auto, not P-384 first."
	p384Java   = " P-384: SunEC has secp384r1. jdk.tls.namedGroups includes it, and it is not preferred over X25519MLKEM768."
	p384Dotnet = " P-384: ECCurve.NamedCurves.nistP384 since .NET Core. ECDsa.Create(ECCurve.NamedCurves.nistP384). SslStream group order follows the OS."
	p384PHP    = " P-384: prime384v1 is in OpenSSL since 1.0.0. PHP has no curve preference of its own."
)

func gradeRuntime(rt Runtime) []Result {
	switch rt.Eco {
	case "go":
		return gradeGo(rt)
	case "node":
		return []Result{gradeNode(rt)}
	case "java":
		return []Result{gradeJava(rt)}
	case "dotnet":
		return []Result{gradeDotnet(rt)}
	case "php":
		return []Result{gradePHP(rt)}
	}
	return nil
}

// gradeGo grades the go line of a go.mod. In a main module it sets the
// GODEBUG defaults, and with them whether crypto/tls offers ML-KEM.
func gradeGo(rt Runtime) []Result {
	var out []Result
	base := Result{Eco: "go", Name: "go", Version: rt.Version, File: rt.File, Source: goSource}
	const scope = " The go line sets these defaults for a binary built from this module; a library's go line does not change its importers."
	if rt.Version != "" {
		r := base
		switch {
		case compareVersions(rt.Version, "1.23") < 0:
			r.Level, r.Need = "watch", "1.24"
			r.Detail = "Built with this go line, crypto/tls keeps classical key exchange by default (GODEBUG tlsmlkem=0). Set go 1.24 or later for X25519MLKEM768 by default." + scope + p384Go
		case compareVersions(rt.Version, "1.24") < 0:
			r.Level, r.Need = "watch", "1.24"
			r.Detail = "Go 1.23 defaults offer only the draft X25519Kyber768Draft00. Set go 1.24 or later for the standard X25519MLKEM768 and crypto/mlkem." + scope + p384Go
		default:
			r.Level = "ok"
			have := []string{"X25519MLKEM768 by default and crypto/mlkem (1.24)"}
			if compareVersions(rt.Version, "1.26") >= 0 {
				have = append(have, "SecP256r1MLKEM768 and SecP384r1MLKEM1024 (1.26)")
			}
			if compareVersions(rt.Version, "1.27") >= 0 {
				have = append(have, "crypto/mldsa and ML-DSA certificates (1.27)")
			}
			r.Detail = "Supported: " + strings.Join(have, "; ") + "." + scope + p384Go
			if compareVersions(rt.Version, "1.27") < 0 {
				r.Detail += " Go 1.27 adds crypto/mldsa."
			}
		}
		out = append(out, r)
	}
	if len(rt.Off) > 0 {
		r := base
		r.Name = "godebug"
		r.Version = strings.Join(rt.Off, " ")
		r.Level, r.Need = "watch", "remove"
		r.Detail = "This godebug setting turns post-quantum TLS key exchange off. Remove it unless a peer breaks on large ClientHellos."
		r.Source = "https://go.dev/doc/godebug"
		out = append(out, r)
	}
	return out
}

// gradeNode grades a Node.js version. Hybrid TLS comes from the bundled
// OpenSSL 3.5 (24.5.0 and 22.20.0); ML-DSA, ML-KEM and SLH-DSA APIs came in
// 24.6, 24.7 and 24.8.
func gradeNode(rt Runtime) Result {
	r := Result{Eco: "node", Name: "node", Version: rt.Version, File: rt.File, Source: nodeSource}
	v := rt.Version
	exact := strings.Count(v, ".") >= 1
	if !exact && !strings.HasPrefix(rt.From, "engines") {
		// .nvmrc "24" installs the newest 24.x.
		v += ".999.999"
	}
	major, _ := strconv.Atoi(strings.SplitN(v, ".", 2)[0])
	from := " (" + rt.From + ")"
	tls := (major == 22 && compareVersions(v, "22.20.0") >= 0) ||
		(major == 24 && compareVersions(v, "24.5.0") >= 0) || major >= 25
	if !tls {
		r.Level, r.Need = "watch", "24.7.0"
		r.Detail = "Node " + rt.Version + from + " bundles an OpenSSL without ML-KEM, so TLS stays classical. Node 24.7.0 or later has hybrid TLS and the ML-KEM and ML-DSA APIs; 22.20.0 or later has hybrid TLS only." + p384Node
		return r
	}
	var have []string
	have = append(have, "OpenSSL 3.5 bundled, so TLS should offer X25519MLKEM768 by default")
	apis := major >= 25 || major == 24
	if apis && compareVersions(v, "24.6.0") >= 0 {
		have = append(have, "ML-DSA (24.6.0)")
	}
	if apis && compareVersions(v, "24.7.0") >= 0 {
		have = append(have, "ML-KEM and PQ WebCrypto (24.7.0)")
	}
	if apis && compareVersions(v, "24.8.0") >= 0 {
		have = append(have, "SLH-DSA (24.8.0)")
	}
	r.Level = "ok"
	r.Detail = "Node " + rt.Version + from + ": " + strings.Join(have, "; ") + ". A distro build linked to an older system OpenSSL does not have these." + p384Node
	if major == 22 {
		r.Detail += " The 22 line has no ML-KEM or ML-DSA APIs; those need 24.7.0."
	}
	return r
}

// gradeJava grades a JDK version. A pinned JDK (.java-version, .sdkmanrc)
// is graded; a compile target (pom.xml, Gradle toolchain) is not the JDK
// that runs the code, so it only gets the table.
//
// ML-KEM and ML-DSA APIs: 24, 25, 26, and the 21.0.13 and 17.0.21 backports.
// Hybrid TLS (X25519MLKEM768 by default in SunJSSE): 25.0.5 and 27, not 26.
func gradeJava(rt Runtime) Result {
	r := Result{Eco: "java", Name: "jdk", Version: rt.Version, File: rt.File, Source: javaSource}
	const table = "JDK 27 and 25.0.5+ offer X25519MLKEM768 in TLS by default; 24, 26, 21.0.13+ and 17.0.21+ have the ML-KEM and ML-DSA APIs but classical TLS."
	from := " (" + rt.From + ")"
	if rt.From != ".java-version" && rt.From != ".sdkmanrc" {
		r.Level = "info"
		r.Detail = "Java " + rt.Version + from + " is the compile target, not the JDK that runs the code. " + table + p384Java
		return r
	}
	v, _, _ := strings.Cut(rt.Version, "-")
	v, _, _ = strings.Cut(v, "+")
	if !strings.Contains(v, ".") {
		v += ".999.999" // "21" means the newest 21.x
	}
	major, _ := strconv.Atoi(strings.SplitN(v, ".", 2)[0])
	tls := major >= 27 || (major == 25 && compareVersions(v, "25.0.5") >= 0)
	apis := major >= 24 || (major == 21 && compareVersions(v, "21.0.13") >= 0) || (major == 17 && compareVersions(v, "17.0.21") >= 0)
	switch {
	case tls:
		r.Level = "ok"
		r.Detail = "JDK " + rt.Version + from + ": ML-KEM and ML-DSA APIs, and X25519MLKEM768 in TLS by default." + p384Java
	case apis:
		r.Level, r.Need = "watch", "25.0.5"
		r.Detail = "JDK " + rt.Version + from + " has the ML-KEM and ML-DSA APIs, but its TLS stays classical. " + table + p384Java
	default:
		r.Level, r.Need = "watch", "25.0.5"
		r.Detail = "JDK " + rt.Version + from + " has no ML-KEM or ML-DSA. " + table + p384Java
	}
	return r
}

// gradeDotnet grades a target framework or SDK. .NET 10 has MLKem, MLDsa
// and SlhDsa, but whether they work, and whether SslStream offers hybrid
// TLS, depends on the OS: OpenSSL 3.5+ on Linux, a Windows build with PQC.
func gradeDotnet(rt Runtime) Result {
	r := Result{Eco: "dotnet", Name: "dotnet", Version: rt.Version, File: rt.File, Source: dotnetSource}
	from := " (" + rt.From + ")"
	const os = " Each class reports IsSupported: it needs OpenSSL 3.5+ on Linux or a Windows build with PQC. SslStream hybrid TLS follows the OS, not the .NET version (off by default on Windows)."
	if compareVersions(rt.Version, "10.0") < 0 {
		r.Level, r.Need = "watch", "10.0"
		r.Detail = ".NET " + rt.Version + from + " has no MLKem or MLDsa. Target net10.0, or add Microsoft.Bcl.Cryptography 10.0.0 (Windows only below net10.0)." + os + p384Dotnet
		return r
	}
	r.Level = "ok"
	r.Detail = ".NET " + rt.Version + from + ": MLKem, MLDsa, SlhDsa and CompositeMLDsa (10.0)."
	if compareVersions(rt.Version, "11.0") >= 0 {
		r.Detail += " CompositeMLKem (11.0, experimental)."
	}
	r.Detail += os + p384Dotnet
	return r
}

// gradePHP reports the PHP floor. PHP has no PQ API of its own: TLS and
// ML-DSA through openssl_sign follow the linked OpenSSL.
func gradePHP(rt Runtime) Result {
	r := Result{Eco: "php", Name: "php", Version: rt.Version, File: rt.File, Source: phpSource, Level: "info"}
	r.Detail = "PHP " + rt.Version + " (" + rt.From + "). PHP has no ML-KEM or ML-DSA API; TLS offers X25519MLKEM768 when PHP is linked to OpenSSL 3.5+, and ML-DSA via openssl_sign needs PHP 8.4+ with OpenSSL 3.5+. A lockfile cannot show which OpenSSL is linked." + p384PHP
	return r
}
