package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/jverhoeks/postquantum/internal/model"
)

// testChain makes root -> intermediate -> leaf for localhost and writes the
// root as a bundle. Each certificate points its AIA at a loopback URL that
// the fetcher refuses, so an attempted fetch shows up in Fetched without
// any network traffic.
func testChain(t *testing.T) (leaf, inter, root *x509.Certificate, bundle string) {
	t.Helper()
	const aia = "http://127.0.0.1:9/issuer.der"
	mk := func(tmpl, parent *x509.Certificate, pub, signer *ecdsa.PrivateKey) *x509.Certificate {
		if parent == nil {
			parent = tmpl
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &pub.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	now := time.Now()
	rk, ik, lk := key(), key(), key()
	ca := func(cn string, serial int64) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true, IsCA: true,
		}
	}
	root = mk(ca("Test Root", 1), nil, rk, rk)
	it := ca("Test Intermediate", 2)
	it.IssuingCertificateURL = []string{aia}
	inter = mk(it, root, ik, rk)
	leaf = mk(&x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "localhost"},
		DNSNames:  []string{"localhost"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IssuingCertificateURL: []string{aia},
	}, inter, lk, ik)
	bundle = filepath.Join(t.TempDir(), "root.pem")
	if err := os.WriteFile(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return leaf, inter, root, bundle
}

// A complete chain verifies as sent: no AIA fetch, nothing missing.
func TestSettleChainComplete(t *testing.T) {
	leaf, inter, _, bundle := testChain(t)
	tgt := Target{Host: "localhost", Port: 443, SNI: "localhost", Display: "localhost:443"}
	var h model.Handshake
	settleChain(context.Background(), &h, []*x509.Certificate{leaf, inter}, tgt, bundle)
	if !h.VerifyOK || !h.HostnameOK {
		t.Fatalf("verify failed: %s", h.VerifyError)
	}
	if len(h.Fetched) != 0 || len(h.MissingIssuers) != 0 {
		t.Fatalf("complete chain fetched %v, missing %v", h.Fetched, h.MissingIssuers)
	}
	if len(h.Certs) != 2 {
		t.Fatalf("%d certs recorded", len(h.Certs))
	}
}

// A leaf alone does not verify, so the fetcher runs.
func TestSettleChainLeafOnly(t *testing.T) {
	leaf, _, _, bundle := testChain(t)
	tgt := Target{Host: "localhost", Port: 443, SNI: "localhost", Display: "localhost:443"}
	var h model.Handshake
	settleChain(context.Background(), &h, []*x509.Certificate{leaf}, tgt, bundle)
	if h.VerifyOK {
		t.Fatal("leaf without its intermediate verified")
	}
	if len(h.Fetched) != 1 {
		t.Fatalf("fetched %v, want one attempt", h.Fetched)
	}
}

// notSent names intermediates that came from somewhere other than the
// server, and never the leaf or the anchor.
func TestNotSent(t *testing.T) {
	leaf, inter, root, _ := testChain(t)
	chain := []*x509.Certificate{leaf, inter, root}
	if got := notSent(chain, []*x509.Certificate{leaf}); !slices.Equal(got, []string{"Test Intermediate"}) {
		t.Fatalf("got %v", got)
	}
	if got := notSent(chain, []*x509.Certificate{leaf, inter}); got != nil {
		t.Fatalf("got %v for a complete chain", got)
	}
	if got := notSent([]*x509.Certificate{leaf, root}, []*x509.Certificate{leaf}); got != nil {
		t.Fatalf("got %v for leaf and anchor only", got)
	}
}
