package probe

import (
	"crypto/x509"
	"encoding/pem"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

// A refused legacy handshake still prints "Cipher is (NONE)" and
// "Cipher : 0000". That must not count as accepted.
func TestParseOpenSSLRefused(t *testing.T) {
	out := `CONNECTED(00000003)
---
no peer certificate available
---
New, (NONE), Cipher is (NONE)
SSL-Session:
    Protocol  : TLSv1
    Cipher    : 0000
---
`
	r := ParseOpenSSL(out, "tlsv1 alert protocol version")
	if r.Accepted {
		t.Fatalf("refused handshake reported as accepted: %+v", r)
	}
}

func TestSTARTTLSRefused(t *testing.T) {
	if !STARTTLSRefused("", "Didn't find STARTTLS in server response, trying anyway...") {
		t.Fatal("missing STARTTLS not detected")
	}
	if STARTTLSRefused("CONNECTED(00000003)\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384", "") {
		t.Fatal("normal handshake flagged as refused")
	}
}

func TestAIAAllowed(t *testing.T) {
	cases := []struct {
		ip      string
		private bool
		want    bool
	}{
		{"8.8.8.8", false, true},
		{"2606:4700::1111", false, true},
		{"127.0.0.1", true, false},
		{"::1", true, false},
		{"169.254.169.254", true, false},
		{"fe80::1", true, false},
		{"0.0.0.0", true, false},
		{"224.0.0.1", true, false},
		{"10.0.0.1", false, false},
		{"10.0.0.1", true, true},
		{"192.168.1.1", false, false},
		{"100.64.0.1", false, false},
		{"100.64.0.1", true, true},
	}
	for _, c := range cases {
		if got := aiaAllowed(netip.MustParseAddr(c.ip), c.private); got != c.want {
			t.Errorf("aiaAllowed(%s, %v) = %v, want %v", c.ip, c.private, got, c.want)
		}
	}
	if aiaDialControl("tcp", "127.0.0.1:80", nil) == nil {
		t.Error("dial control allowed loopback")
	}
}

// A chain that only verifies against --bundle is a private PKI, not public web.
func TestVerifyChainBundleIsNotPublic(t *testing.T) {
	_, der := testCert(t)
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	tgt := Target{Host: "localhost", Port: 443, SNI: "localhost"}
	ok, verr, hostOK, _, public := verifyChain([]*x509.Certificate{cert}, tgt, bundle)
	if !ok || !hostOK {
		t.Fatalf("bundle verify failed: %s", verr)
	}
	if public {
		t.Fatal("bundle-anchored chain marked as public web")
	}
	ok, _, _, _, public = verifyChain([]*x509.Certificate{cert}, tgt, "")
	if ok || public {
		t.Fatal("self-signed cert verified against system roots")
	}
}
