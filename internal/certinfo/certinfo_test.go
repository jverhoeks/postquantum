package certinfo

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/jverhoeks/postquantum/internal/score"
)

func TestMLDSAAndP256(t *testing.T) {
	now := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	pq := mint(t, "mldsa", now)
	rec := From(pq, "test", "leaf", 0, now)
	if rec.Family != "pq-pure" || !rec.PQSignature || rec.PEM == "" || rec.SANs.DNS[0] != "mldsa.example" {
		t.Fatalf("%+v", rec)
	}
	if rec.DaysValid < 300 || rec.SHA256 == "" || rec.SPKISha256 == "" {
		t.Fatalf("lifetime or fingerprint missing: %+v", rec)
	}
	p256 := mint(t, "p256", now)
	leaf := From(p256, "test", "leaf", 0, now)
	if !leaf.P256 || leaf.Family != "elliptic" {
		t.Fatalf("%+v", leaf)
	}
	ca := leaf
	ca.IsCA = true
	ca.NotAfter = time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	s := score.CertScore(ca, true, ca.NotAfter, now)
	if !s.Alarm {
		t.Fatalf("public P-256 CA still valid on the cutoff should alarm: %+v", s)
	}
}

func mint(t *testing.T, kind string, now time.Time) *x509.Certificate {
	t.Helper()
	var pub any
	var priv crypto.Signer
	switch kind {
	case "mldsa":
		k, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		priv, pub = k, k.Public()
	default:
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		priv, pub = k, k.Public()
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: kind + ".example"},
		NotBefore:             now,
		NotAfter:              now.Add(397 * 24 * time.Hour),
		DNSNames:              []string{kind + ".example"},
		IsCA:                  kind == "p256",
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
