package gen

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jverhoeks/postquantum/internal/certinfo"
)

func TestSafeName(t *testing.T) {
	cases := map[string]string{
		"ca":          "ca",
		"../../etc/x": "etc-x",
		"a/b":         "a-b",
		"..":          "pqcheck",
		"":            "pqcheck",
		"my key.v1":   "my-key.v1",
		".hidden":     "hidden",
		"-rf":         "rf",
	}
	for in, want := range cases {
		if got := safeName(in); got != want {
			t.Errorf("safeName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWritePrivateForceResetsMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k.key")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePrivate(path, []byte("new"), false); err == nil {
		t.Fatal("overwrote without force")
	}
	if err := writePrivate(path, []byte("new"), true); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o after --force", st.Mode().Perm())
	}
}

func opensslWithMLDSA(t *testing.T) string {
	t.Helper()
	for _, p := range []string{os.Getenv("PQCHECK_OPENSSL"), "/opt/homebrew/bin/openssl", "/usr/local/bin/openssl", "/usr/bin/openssl"} {
		if p == "" {
			continue
		}
		if _, err := os.Stat(p); err != nil {
			continue
		}
		if exec.Command(p, "genpkey", "-algorithm", "ML-DSA-44").Run() == nil {
			return p
		}
	}
	t.Skip("no openssl with ML-DSA support (3.5 or later)")
	return ""
}

func TestEncryptedCASignsLeaf(t *testing.T) {
	bin := opensslWithMLDSA(t)
	dir := t.TempDir()
	const pass = "correct horse battery staple"
	ca, err := Cert(CertOptions{Alg: "mldsa65", CN: "ca.example", CA: true, Name: "ca", Out: dir, Passphrase: pass, OpenSSL: bin})
	if err != nil {
		if strings.Contains(err.Error(), "unknown") || strings.Contains(err.Error(), "unsupported") {
			t.Skipf("openssl %s cannot encrypt ML-DSA keys: %v", bin, err)
		}
		t.Fatal(err)
	}
	keyPEM := mustRead(t, ca.KeyPath)
	if !strings.Contains(string(keyPEM), "ENCRYPTED PRIVATE KEY") {
		t.Fatal("CA key was not written encrypted")
	}
	if _, err := Cert(CertOptions{Alg: "mldsa44", CN: "app.example", CACert: ca.CertPath, CAKey: ca.KeyPath, Name: "bad", Out: dir, Passphrase: "wrong", NoPassphrase: false, OpenSSL: bin}); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	leaf, err := Cert(CertOptions{Alg: "mldsa44", CN: "app.example", SANs: []string{"app.example"}, CACert: ca.CertPath, CAKey: ca.KeyPath, Name: "leaf", Out: dir, Passphrase: pass, OpenSSL: bin})
	if err != nil {
		t.Fatal(err)
	}
	caCerts, _ := certinfo.ParsePEM(mustRead(t, ca.CertPath))
	kids, err := certinfo.ParsePEM(mustRead(t, leaf.CertPath))
	if err != nil {
		t.Fatal(err)
	}
	if err := kids[0].CheckSignatureFrom(caCerts[0]); err != nil {
		t.Fatalf("leaf not signed by encrypted CA: %v", err)
	}
}

// OpenSSL 3.5 writes ML-DSA keys as seed plus expanded key. A CA key made
// with openssl genpkey must still load for --ca-key, and the key rebuilt from
// the seed must be the one OpenSSL made.
func TestParseSignerOpenSSLMLDSA(t *testing.T) {
	bin := opensslWithMLDSA(t)
	for _, alg := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		keyPEM, err := exec.Command(bin, "genpkey", "-algorithm", alg).Output()
		if err != nil {
			t.Skipf("%s cannot generate %s: %v", bin, alg, err)
		}
		signer, err := parseSigner(keyPEM)
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		cmd := exec.Command(bin, "pkey", "-pubout", "-outform", "DER")
		cmd.Stdin = bytes.NewReader(keyPEM)
		pubDER, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		want, err := x509.ParsePKIXPublicKey(pubDER)
		if err != nil {
			t.Fatalf("%s public key: %v", alg, err)
		}
		eq, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
		if !ok || !eq.Equal(want) {
			t.Fatalf("%s: key rebuilt from the seed does not match OpenSSL's public key", alg)
		}
	}
}
