package gen

import (
	"os"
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
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	t.Skip("openssl not found")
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
