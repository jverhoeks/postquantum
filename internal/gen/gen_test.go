package gen

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jverhoeks/postquantum/internal/certinfo"
)

func TestCertRoundTrip(t *testing.T) {
	dir := t.TempDir()
	res, err := Cert(CertOptions{
		Alg: "mldsa65", CN: "pq.example", SANs: []string{"pq.example", "dns:www.pq.example"},
		CA: true, Name: "ca", Out: dir, NoPassphrase: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Cert.Family != "pq-pure" || !res.Cert.PQSignature {
		t.Fatalf("%+v", res.Cert)
	}
	st, err := os.Stat(res.KeyPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %o", st.Mode().Perm())
	}
	body, err := os.ReadFile(filepath.Join(dir, "ca-options.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "pass") {
		t.Fatalf("options leaked a passphrase field: %s", body)
	}
	certs, err := certinfo.ParsePEM([]byte(res.Cert.PEM))
	if err != nil {
		t.Fatal(err)
	}
	if err := certs[0].CheckSignatureFrom(certs[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := Cert(CertOptions{Alg: "ec-p256", NoPassphrase: true, Out: dir}); err == nil {
		t.Fatal("P-256 should be refused")
	}
	leaf, err := Cert(CertOptions{
		Alg: "mldsa44", CN: "app.example", SANs: []string{"app.example"},
		CACert: res.CertPath, CAKey: res.KeyPath, Name: "leaf", Out: dir, NoPassphrase: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	kids, err := certinfo.ParsePEM(mustRead(t, leaf.CertPath))
	if err != nil {
		t.Fatal(err)
	}
	if err := kids[0].CheckSignatureFrom(certs[0]); err != nil {
		t.Fatalf("leaf not signed by CA: %v", err)
	}
	if kids[0].Issuer.CommonName != "pq.example" {
		t.Fatalf("issuer %s", kids[0].Issuer.CommonName)
	}
}

func TestSSHEd25519(t *testing.T) {
	if _, err := os.Stat("/usr/bin/ssh-keygen"); err != nil {
		if _, err2 := os.Stat("/opt/homebrew/bin/ssh-keygen"); err2 != nil {
			t.Skip("ssh-keygen not found")
		}
	}
	dir := t.TempDir()
	res, err := SSH(SSHOptions{Type: "ed25519", Out: dir, NoPassphrase: true, Name: "id_test"})
	if err != nil {
		t.Fatal(err)
	}
	pub, err := os.ReadFile(res.PublicPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(pub), "ssh-ed25519 ") {
		t.Fatalf("pub %s", pub)
	}
	if strings.Contains(string(pub), "PRIVATE") {
		t.Fatal("public file has a private key")
	}
	_ = x509.Certificate{}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
