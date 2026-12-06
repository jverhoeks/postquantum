package deps

import (
	"strconv"
	"strings"
)

func gradeRuntime(rt Runtime) []Result {
	switch rt.Eco {
	case "go":
		return gradeGo(rt)
	case "node":
		return []Result{gradeNode(rt)}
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
			r.Detail = "Built with this go line, crypto/tls keeps classical key exchange by default (GODEBUG tlsmlkem=0). Set go 1.24 or later for X25519MLKEM768 by default." + scope
		case compareVersions(rt.Version, "1.24") < 0:
			r.Level, r.Need = "watch", "1.24"
			r.Detail = "Go 1.23 defaults offer only the draft X25519Kyber768Draft00. Set go 1.24 or later for the standard X25519MLKEM768 and crypto/mlkem." + scope
		default:
			r.Level = "ok"
			have := []string{"X25519MLKEM768 by default and crypto/mlkem (1.24)"}
			if compareVersions(rt.Version, "1.26") >= 0 {
				have = append(have, "SecP256r1MLKEM768 and SecP384r1MLKEM1024 (1.26)")
			}
			if compareVersions(rt.Version, "1.27") >= 0 {
				have = append(have, "crypto/mldsa and ML-DSA certificates (1.27)")
			}
			r.Detail = "Supported: " + strings.Join(have, "; ") + "." + scope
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
		r.Detail = "Node " + rt.Version + from + " bundles an OpenSSL without ML-KEM, so TLS stays classical. Node 24.7.0 or later has hybrid TLS and the ML-KEM and ML-DSA APIs; 22.20.0 or later has hybrid TLS only."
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
	r.Detail = "Node " + rt.Version + from + ": " + strings.Join(have, "; ") + ". A distro build linked to an older system OpenSSL does not have these."
	if major == 22 {
		r.Detail += " The 22 line has no ML-KEM or ML-DSA APIs; those need 24.7.0."
	}
	return r
}
