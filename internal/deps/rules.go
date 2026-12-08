package deps

import "strings"

// The PQ support table. Every row was checked on the AsOf date; Source is
// the page to re-read when updating it (a changelog or release list where
// one exists, otherwise the registry page). A library missing here is not graded: absent
// means unknown, never "no PQ".

// AsOf is when the table was last checked.
const AsOf = "2026-12-08"

type step struct {
	Min  string // first version with it
	What string
}

type rule struct {
	Eco   string // go, npm, pypi, cargo
	Name  string // as in the lockfile; PyPI names are PEP 503 normalised
	Steps []step // in version order
	// Need is the version from which the library counts as supported.
	Need string
	// NoPQ says the library has no post-quantum support at all.
	NoPQ string
	// Replace marks a NoPQ library with a direct PQ successor (a pre-standard
	// Kyber or Dilithium crate). Other NoPQ libraries are often transitive,
	// so they are listed as info, not as something to replace.
	Replace bool
	// Backend explains what else must be true for the support to work.
	Backend string
	// Requires names another package in the same lockfile that must be at
	// least Min for Need to mean anything (paramiko needs cryptography).
	Requires *step
	// ReqName is the package Requires refers to.
	ReqName string
	// Floor is a minimum version for a security fix, with its reason.
	Floor, FloorWhy string
	// Wrong flags a name that is not the library people expect.
	Wrong string
	// P384 says how this library uses classical P-384 (secp384r1), the
	// interim curve while P-256 is an error. Empty for a pure ML-KEM or
	// ML-DSA crate, which does not speak curves.
	P384 string
	// Lines gives a different Need per major version, for a library that
	// shipped the same support on two release lines.
	Lines  map[string]string
	Source string
}

var rules = []rule{
	// Go modules. The Go toolchain itself is graded from the go line.
	{Eco: "go", Name: "golang.org/x/crypto", Need: "v0.38.0",
		Steps:   []step{{"v0.38.0", "SSH key exchange mlkem768x25519-sha256, first in the default list"}},
		Backend: "Needs a Go 1.24+ toolchain. No sntrup761 and no ML-KEM or ML-DSA package of its own.",
		P384:    "ecdsa-sha2-nistp384 host keys. The default key exchange is mlkem768x25519, not a P-384 hybrid.",
		Source:  "https://pkg.go.dev/golang.org/x/crypto@v0.38.0/ssh"},
	{Eco: "go", Name: "github.com/cloudflare/circl", Need: "v1.5.0",
		Steps:  []step{{"v1.4.0", "ML-KEM (kem/mlkem)"}, {"v1.5.0", "ML-DSA (sign/mldsa) and the X25519MLKEM768 hybrid KEM"}, {"v1.6.0", "X-Wing hybrid KEM"}, {"v1.6.2", "SLH-DSA"}},
		Source: "https://github.com/cloudflare/circl/releases"},
	{Eco: "go", Name: "github.com/open-quantum-safe/liboqs-go",
		Backend: "A cgo wrapper: what works depends on the linked liboqs C library. ML-KEM and ML-DSA need liboqs 0.12.0 or later.",
		Source:  "https://github.com/open-quantum-safe/liboqs-go/releases"},

	// Python (PEP 503 names).
	{Eco: "pypi", Name: "cryptography", Need: "48.0.0",
		Steps: []step{
			{"47.0.0", "ML-KEM and ML-DSA, but only when built against AWS-LC or BoringSSL (not the usual wheels)"},
			{"48.0.0", "ML-KEM and ML-DSA with OpenSSL 3.5+, so the standard wheels have them"},
			{"51.0.0", "OpenSSH ssh-mldsa44-ed25519 keys"}},
		Backend: "Wheels bundle OpenSSL 3.5 since 45.0.1. A build against an older system OpenSSL has no ML-KEM or ML-DSA.",
		P384:    "ec.SECP384R1() for ECDSA and ECDH, long before the ML-KEM floor. Not a default TLS group.",
		Source:  "https://github.com/pyca/cryptography/blob/main/CHANGELOG.rst"},
	{Eco: "pypi", Name: "pyopenssl",
		Backend: "No PQ API of its own. TLS groups come from the OpenSSL inside cryptography; with cryptography wheels 45.0.1+ (OpenSSL 3.5) X25519MLKEM768 should be a default group.",
		P384:    "secp384r1 follows that OpenSSL. It is not preferred over X25519MLKEM768.",
		Source:  "https://pypi.org/project/pyOpenSSL/"},
	{Eco: "pypi", Name: "liboqs-python", Need: "0.16.0",
		Steps:    []step{{"0.16.0", "ML-KEM, ML-DSA and SLH-DSA through liboqs"}},
		Floor:    "0.16.0.2",
		FloorWhy: "Versions before 0.16.0.2 allow ML-DSA signature forgery and ML-KEM secret recovery (GHSA-w696-4vrr-x6x3). Upgrade now.",
		Backend:  "Needs the liboqs C library.",
		Source:   "https://github.com/open-quantum-safe/liboqs-python/releases"},
	{Eco: "pypi", Name: "oqs",
		Wrong:  "The PyPI package named oqs is an unrelated project (Open Quick Script), not Open Quantum Safe. The Open Quantum Safe binding is liboqs-python.",
		Source: "https://pypi.org/project/oqs/"},
	{Eco: "pypi", Name: "pqcrypto", Need: "0.3.0",
		Steps:  []step{{"0.3.0", "ML-KEM and ML-DSA"}},
		Source: "https://pypi.org/project/pqcrypto/#history"},
	{Eco: "pypi", Name: "kyber-py", Need: "1.0.1",
		Steps:  []step{{"1.0.1", "pure-Python ML-KEM"}},
		Source: "https://pypi.org/project/kyber-py/#history"},
	{Eco: "pypi", Name: "dilithium-py", Need: "1.0.0",
		Steps:  []step{{"1.0.0", "pure-Python ML-DSA"}},
		Source: "https://pypi.org/project/dilithium-py/#history"},
	{Eco: "pypi", Name: "asyncssh", Need: "2.24.0",
		Steps: []step{
			{"2.12.0", "SSH sntrup761x25519-sha512 (needs liboqs)"},
			{"2.18.0", "SSH ML-KEM key exchange (needs liboqs)"},
			{"2.24.0", "SSH ML-KEM key exchange through cryptography, no liboqs needed"}},
		ReqName: "cryptography", Requires: &step{"48.0.0", "ML-KEM in cryptography"},
		P384:   "ecdsa-sha2-nistp384 host keys.",
		Source: "https://github.com/ronf/asyncssh/blob/develop/docs/changes.rst"},
	{Eco: "pypi", Name: "paramiko", Need: "5.1.0",
		Steps:   []step{{"5.1.0", "SSH key exchange mlkem768x25519-sha256, preferred when cryptography provides ML-KEM"}},
		ReqName: "cryptography", Requires: &step{"48.0.0", "ML-KEM in cryptography"},
		P384:   "ecdsa-sha2-nistp384 host keys.",
		Source: "https://www.paramiko.org/changelog.html"},
	{Eco: "pypi", Name: "pycryptodome", Need: "4.2.0",
		Steps:  []step{{"4.1.0", "ML-DSA"}, {"4.2.0", "ML-KEM"}, {"4.6.0", "SLH-DSA"}},
		P384:   "ECC P-384. Not a TLS stack.",
		Source: "https://github.com/Legrandin/pycryptodome/blob/master/Changelog.rst"},
	{Eco: "pypi", Name: "pycryptodomex",
		NoPQ:   "Frozen on the 3.x line with security fixes only; PQ is in pycryptodome 4.1+.",
		Source: "https://github.com/Legrandin/pycryptodome/blob/master/Changelog.rst"},
	{Eco: "pypi", Name: "pynacl",
		NoPQ:   "libsodium binding with no post-quantum algorithms.",
		Source: "https://pypi.org/project/PyNaCl/"},

	// npm.
	{Eco: "npm", Name: "@noble/post-quantum", Need: "0.2.0",
		Steps:  []step{{"0.2.0", "final ML-KEM, ML-DSA and SLH-DSA (0.1 had the drafts)"}, {"0.5.0", "hybrids: X-Wing and ML-KEM with X25519 or P-256/P-384"}},
		P384:   "0.5.0 hybrids include ML-KEM with P-384. Prefer the X25519 hybrid. The P-256 hybrid is the curve to retire.",
		Source: "https://github.com/paulmillr/noble-post-quantum/releases"},
	{Eco: "npm", Name: "mlkem", Need: "2.3.0",
		Steps:  []step{{"2.3.0", "ML-KEM matching final FIPS 203"}},
		Source: "https://github.com/dajiaji/webpqc/blob/main/packages/mlkem/CHANGES.md"},
	{Eco: "npm", Name: "crystals-kyber", Replace: true,
		NoPQ:   "Kyber round 3 only, not ML-KEM, last released in 2022. Use mlkem or @noble/post-quantum.",
		Source: "https://www.npmjs.com/package/crystals-kyber"},
	{Eco: "npm", Name: "node-forge",
		NoPQ:   "No post-quantum algorithms.",
		P384:   "ECDSA secp384r1. No post-quantum hybrid.",
		Source: "https://www.npmjs.com/package/node-forge"},
	{Eco: "npm", Name: "ssh2",
		NoPQ:   "No post-quantum SSH key exchange (no mlkem or sntrup).",
		P384:   "ecdsa-sha2-nistp384 host keys. No ML-KEM key exchange.",
		Source: "https://www.npmjs.com/package/ssh2"},
	{Eco: "npm", Name: "jose", Need: "6.1.0",
		Steps:   []step{{"6.1.0", "ML-DSA JOSE algorithm identifiers"}},
		Backend: "The ML-DSA keys come from the runtime; Node has ML-DSA from 24.6.0.",
		P384:    "ES384 (ECDSA P-384) as well as ML-DSA.",
		Source:  "https://github.com/panva/jose/releases"},

	// Rust crates.
	{Eco: "cargo", Name: "rustls", Need: "0.23.27",
		Steps: []step{
			{"0.23.22", "X25519MLKEM768 on by default, low priority"},
			{"0.23.27", "X25519MLKEM768 preferred by default"},
			{"0.23.44", "ML-DSA certificates"},
			{"0.23.48", "X25519MLKEM768 always preferred; the ring provider is deprecated"}},
		Backend: "Only with the aws-lc-rs crypto provider; the ring provider has no PQ.",
		P384:    "SECP384R1 is in both the ring and aws-lc-rs providers. It is not a default group; the default is X25519MLKEM768 then X25519. Add it on the CryptoProvider.",
		Source:  "https://github.com/rustls/rustls/releases"},
	{Eco: "cargo", Name: "rustls-post-quantum", Need: "0.2.0",
		Steps:  []step{{"0.2.0", "X25519MLKEM768"}},
		Source: "https://github.com/rustls/rustls/releases"},
	{Eco: "cargo", Name: "aws-lc-rs", Need: "1.12.0",
		Steps:  []step{{"1.12.0", "ML-KEM stable"}, {"1.18.0", "ML-DSA stable"}},
		P384:   "P-384 ECDSA and ECDH. rustls offers SecP384r1MLKEM1024 on this provider; this crate does not put that hybrid first.",
		Source: "https://github.com/aws/aws-lc-rs/releases"},
	{Eco: "cargo", Name: "ring",
		NoPQ:   "No post-quantum algorithms. rustls with the ring provider gets classical key exchange only.",
		P384:   "ECDSA and ECDH P-384. No post-quantum algorithms, so this is only the interim classical curve.",
		Source: "https://github.com/rustls/rustls/releases"},
	{Eco: "cargo", Name: "ml-kem", Need: "0.2.0",
		Steps:  []step{{"0.2.0", "ML-KEM matching final FIPS 203"}},
		Source: "https://crates.io/crates/ml-kem"},
	{Eco: "cargo", Name: "ml-dsa", Need: "0.1.0",
		Steps:  []step{{"0.1.0", "ML-DSA"}},
		Source: "https://crates.io/crates/ml-dsa"},
	{Eco: "cargo", Name: "slh-dsa", Need: "0.1.0",
		Steps:  []step{{"0.1.0", "SLH-DSA (final FIPS 205)"}},
		Source: "https://crates.io/crates/slh-dsa"},
	{Eco: "cargo", Name: "pqcrypto", Need: "0.18.0",
		Steps:  []step{{"0.18.0", "ML-KEM and ML-DSA (replacing the Kyber and Dilithium crates)"}},
		Source: "https://crates.io/crates/pqcrypto"},
	{Eco: "cargo", Name: "pqcrypto-mlkem", Need: "0.1.0",
		Steps:  []step{{"0.1.0", "ML-KEM"}},
		Source: "https://crates.io/crates/pqcrypto"},
	{Eco: "cargo", Name: "pqcrypto-mldsa", Need: "0.1.0",
		Steps:  []step{{"0.1.0", "ML-DSA"}},
		Source: "https://crates.io/crates/pqcrypto"},
	{Eco: "cargo", Name: "pqcrypto-kyber", Replace: true,
		NoPQ:   "Pre-standard Kyber, replaced by pqcrypto-mlkem.",
		Source: "https://crates.io/crates/pqcrypto"},
	{Eco: "cargo", Name: "pqcrypto-dilithium", Replace: true,
		NoPQ:   "Pre-standard Dilithium, replaced by pqcrypto-mldsa.",
		Source: "https://crates.io/crates/pqcrypto"},
	{Eco: "cargo", Name: "oqs", Need: "0.10.0",
		Steps:   []step{{"0.10.0", "ML-KEM and ML-DSA"}},
		Backend: "Builds or links liboqs.",
		Source:  "https://github.com/open-quantum-safe/liboqs-rust/releases"},
	{Eco: "cargo", Name: "russh", Need: "0.54.6",
		Steps:  []step{{"0.54.6", "SSH mlkem768x25519-sha256, first in the default list"}, {"0.66.0", "sntrup761x25519 (opt-in) and ML-DSA host keys"}},
		Source: "https://github.com/Eugeny/russh/releases"},
	{Eco: "cargo", Name: "openssl",
		Backend: "TLS groups follow the system OpenSSL: X25519MLKEM768 is a default group with OpenSSL 3.5+.",
		P384:    "secp384r1 follows the system OpenSSL.",
		Source:  "https://docs.rs/openssl"},
	{Eco: "cargo", Name: "libcrux-ml-kem", Need: "0",
		Steps:  []step{{"0", "formally verified ML-KEM"}},
		Source: "https://crates.io/crates/libcrux-ml-kem"},
	{Eco: "cargo", Name: "libcrux-ml-dsa", Need: "0",
		Steps:  []step{{"0", "formally verified ML-DSA"}},
		Source: "https://crates.io/crates/libcrux-ml-dsa"},
	// Java (Maven group:artifact). The JDK is graded separately.
	{Eco: "maven", Name: "org.bouncycastle:bcprov-jdk18on", Need: "1.79",
		Steps:  []step{{"1.72", "draft Kyber and Dilithium (BCPQC provider)"}, {"1.79", "final ML-KEM, ML-DSA and SLH-DSA"}},
		P384:   "ECDSA and ECDH secp384r1, long before ML-KEM.",
		Source: bcJavaSource},
	{Eco: "maven", Name: "org.bouncycastle:bcprov-jdk15to18", Need: "1.79",
		Steps:  []step{{"1.72", "draft Kyber and Dilithium (BCPQC provider)"}, {"1.79", "final ML-KEM, ML-DSA and SLH-DSA"}},
		P384:   "ECDSA and ECDH secp384r1, long before ML-KEM.",
		Source: bcJavaSource},
	{Eco: "maven", Name: "org.bouncycastle:bcpkix-jdk18on", Need: "1.79",
		Steps:  []step{{"1.79", "ML-KEM, ML-DSA and SLH-DSA OIDs and certificates"}, {"1.81", "CMS SignedData with ML-DSA"}},
		Source: bcJavaSource},
	{Eco: "maven", Name: "org.bouncycastle:bctls-jdk18on", Need: "1.81",
		Steps: []step{{"1.78", "draft ML-KEM key exchange"}, {"1.81", "X25519MLKEM768 key exchange"}, {"1.82", "ML-DSA signature schemes"},
			{"1.83", "SLH-DSA signature schemes"}, {"1.86", "SecP256r1MLKEM768 and SecP384r1MLKEM1024 in the default groups"}, {"1.87", "X25519MLKEM768 first in the default groups"}},
		P384:   "Classical secp384r1, and SecP384r1MLKEM1024 in the default groups from 1.86.",
		Source: bcJavaSource},
	{Eco: "maven", Name: "org.bouncycastle:bcprov-jdk15on", NoPQ: "Frozen at 1.70 (2021), before ML-KEM and ML-DSA. Move to bcprov-jdk18on 1.79 or later.", Replace: true,
		Source: "https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk15on/maven-metadata.xml"},
	{Eco: "maven", Name: "org.bouncycastle:bcpkix-jdk15on", NoPQ: "Frozen at 1.70 (2021), before ML-KEM and ML-DSA. Move to bcpkix-jdk18on 1.79 or later.", Replace: true,
		Source: "https://repo1.maven.org/maven2/org/bouncycastle/bcpkix-jdk15on/maven-metadata.xml"},
	{Eco: "maven", Name: "org.apache.sshd:sshd-core", Need: "2.15.0",
		Steps: []step{{"2.13.0", "SSH key exchange sntrup761x25519-sha512@openssh.com"}, {"2.14.0", "sntrup761x25519-sha512"},
			{"2.15.0", "SSH key exchange mlkem768x25519-sha256, mlkem768nistp256-sha256 and mlkem1024nistp384-sha384"}},
		Backend: "Needs Bouncy Castle on the classpath.",
		P384:    "ecdsa-sha2-nistp384, and mlkem1024nistp384-sha384 from 2.15.0.",
		Source:  "https://github.com/apache/mina-sshd/blob/master/docs/changes/2.15.0.md"},
	{Eco: "maven", Name: "com.github.mwiede:jsch", Need: "0.2.22",
		Steps: []step{{"0.2.16", "SSH key exchange sntrup761x25519-sha512@openssh.com"}, {"0.2.22", "sntrup761x25519-sha512 and the mlkem SSH key exchanges"},
			{"0.2.25", "mlkem key exchange on the JDK's own ML-KEM (JDK 24+)"}},
		P384:   "ecdsa-sha2-nistp384 host keys.",
		Source: "https://github.com/mwiede/jsch/blob/master/ChangeLog.md"},
	{Eco: "maven", Name: "software.amazon.cryptools:AmazonCorrettoCryptoProvider", Need: "2.5.0",
		Steps:   []step{{"2.5.0", "ML-DSA (AWS-LC)"}},
		Backend: "No ML-KEM in a released version yet.",
		P384:    "P-384 ECDSA and ECDH in AWS-LC.",
		Source:  "https://github.com/corretto/amazon-corretto-crypto-provider/blob/main/CHANGELOG.md"},
	{Eco: "maven", Name: "org.conscrypt:conscrypt-openjdk-uber", Need: "2.6.0",
		Steps:  []step{{"2.6.0", "ML-KEM, ML-DSA, SLH-DSA, X-Wing, and TLS with X25519MLKEM768"}, {"2.7.0", "X25519MLKEM768 in TLS by default"}},
		P384:   "P-384 named groups. The hybrid default from 2.7.0 is X25519MLKEM768.",
		Source: "https://github.com/google/conscrypt/releases"},
	{Eco: "maven", Name: "com.google.crypto.tink:tink", Need: "1.21.0",
		Steps:  []step{{"1.21.0", "ML-DSA"}, {"1.22.0", "ML-DSA-44 and SLH-DSA"}, {"1.24.0", "JWT with ML-DSA and composite ML-DSA"}},
		P384:   "ECDSA_P384_SHA384 signatures.",
		Source: "https://github.com/tink-crypto/tink-java/releases"},

	// .NET (NuGet ids, lower case). The target framework is graded separately.
	{Eco: "nuget", Name: "bouncycastle.cryptography", Need: "2.5.0",
		Steps:  []step{{"2.0.0", "draft Kyber, Dilithium and SPHINCS+"}, {"2.5.0", "final ML-KEM, ML-DSA and SLH-DSA"}, {"2.7.0", "TLS X25519MLKEM768 and ML-DSA and SLH-DSA signature schemes"}},
		P384:   "ECDSA and ECDH secp384r1.",
		Source: "https://github.com/bcgit/bc-csharp/blob/master/crypto/ReleaseNotes.md"},
	{Eco: "nuget", Name: "portable.bouncycastle", NoPQ: "Frozen at 1.9.0, before ML-KEM and ML-DSA. Move to BouncyCastle.Cryptography 2.5.0 or later.", Replace: true,
		Source: "https://www.nuget.org/packages/Portable.BouncyCastle"},
	{Eco: "nuget", Name: "bouncycastle", NoPQ: "Frozen at 1.8.9, before ML-KEM and ML-DSA. Move to BouncyCastle.Cryptography 2.5.0 or later.", Replace: true,
		Source: "https://www.nuget.org/packages/BouncyCastle"},
	{Eco: "nuget", Name: "bouncycastle.netcore", NoPQ: "An unofficial repack with draft Kyber and Dilithium only. Move to BouncyCastle.Cryptography 2.5.0 or later.", Replace: true,
		Source: "https://www.nuget.org/packages/BouncyCastle.NetCore"},
	{Eco: "nuget", Name: "ssh.net", Need: "2025.0.0",
		Steps:  []step{{"2025.0.0", "SSH key exchange sntrup761x25519-sha512 and mlkem768x25519-sha256"}},
		P384:   "ecdsa-sha2-nistp384 host keys.",
		Source: "https://github.com/sshnet/SSH.NET/releases/tag/2025.0.0"},
	{Eco: "nuget", Name: "renci.sshnet", NoPQ: "The old package id, last released as 1.0.0. Move to SSH.NET 2025.0.0 or later.", Replace: true,
		Source: "https://www.nuget.org/packages/Renci.SshNet"},
	{Eco: "nuget", Name: "microsoft.bcl.cryptography", Need: "10.0.0",
		Steps:   []step{{"10.0.0", "MLKem, MLDsa, SlhDsa and CompositeMLDsa for targets below net10.0"}},
		Backend: "Below net10.0 only the Windows CNG implementation ships: check IsSupported, and expect no PQ on Linux.",
		Source:  "https://github.com/dotnet/runtime/blob/release/10.0/src/libraries/Microsoft.Bcl.Cryptography/src/PACKAGE.md"},

	// PHP (Composer names). PHP itself has no PQ API.
	{Eco: "composer", Name: "phpseclib/phpseclib", NoPQ: "No ML-KEM or sntrup761 SSH key exchange as of 3.0.59 and 4.0.4.",
		P384:   "ECDSA secp384r1. No ML-KEM key exchange.",
		Source: "https://github.com/phpseclib/phpseclib/blob/master/phpseclib/Net/SSH2.php"},
	{Eco: "composer", Name: "paragonie/sodium_compat", Need: "2.6.0", Lines: map[string]string{"1": "1.25.0"},
		Steps:  []step{{"1.25.0", "ML-KEM-768, X-Wing and ML-DSA-44 in pure PHP (1.x line)"}, {"2.6.0", "the same on the 2.x line"}, {"2.6.1", "ext-pqcrypto when it is loaded"}},
		Source: "https://github.com/paragonie/sodium_compat/releases"},
	{Eco: "composer", Name: "paragonie/pqcrypto_compat", Need: "0.1.0",
		Steps:  []step{{"0.1.0", "ML-KEM, X-Wing and ML-DSA in pure PHP"}},
		Source: "https://github.com/paragonie/pqcrypto_compat/releases"},
	{Eco: "composer", Name: "web-token/jwt-framework", Need: "4.3.0",
		Steps:   []step{{"4.3.0", "ML-DSA-44/65/87 and the AKP key type"}},
		Backend: "Needs PHP 8.4+ linked to OpenSSL 3.5+ at run time.",
		Source:  "https://github.com/web-token/jwt-framework/releases/tag/4.3.0"},
	{Eco: "composer", Name: "firebase/php-jwt", NoPQ: "No ML-DSA as of 7.2.2.",
		Source: "https://github.com/firebase/php-jwt/releases"},
	{Eco: "composer", Name: "lcobucci/jwt", NoPQ: "No ML-DSA as of 5.7.0.",
		Source: "https://github.com/lcobucci/jwt/releases"},
}

var ruleIndex = func() map[string]*rule {
	m := map[string]*rule{}
	for i := range rules {
		r := &rules[i]
		m[r.Eco+" "+r.Name] = r
	}
	return m
}()

func lookup(eco, name string) *rule {
	switch eco {
	case "pypi":
		name = normalizePy(name)
	case "nuget", "composer":
		name = strings.ToLower(name)
	}
	return ruleIndex[eco+" "+name]
}

const (
	goSource     = "https://go.dev/doc/go1.24"
	nodeSource   = "https://github.com/nodejs/node/blob/main/doc/changelogs/CHANGELOG_V24.md"
	bcJavaSource = "https://github.com/bcgit/bc-java/blob/main/docs/releasenotes.md"
	javaSource   = "https://openjdk.org/jeps/527"
	dotnetSource = "https://learn.microsoft.com/en-us/dotnet/core/whats-new/dotnet-10/libraries"
	phpSource    = "https://github.com/openssl/openssl/blob/openssl-3.5/NEWS.md"
)
