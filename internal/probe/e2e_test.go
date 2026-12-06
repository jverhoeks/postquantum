package probe

// End-to-end probes against TLS and SMTP servers on 127.0.0.1. They need no
// network and no committed keys: the certificate is made per test run.
//
// The checks that ask openssl for ML-KEM groups need OpenSSL 3.5 or later.
// They skip without it, unless PQCHECK_REQUIRE_PQ=1, which turns the skip
// into a failure so a CI job with a capable openssl cannot pass silently.

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// anyOpenSSL is any openssl or LibreSSL binary, for the legacy tries.
func anyOpenSSL(t *testing.T) string {
	t.Helper()
	bin := Bin("")
	if _, err := exec.LookPath(bin); err != nil {
		t.Skip("no openssl on PATH")
	}
	return bin
}

// pqOpenSSL is an openssl that can do ML-KEM key exchange.
func pqOpenSSL(t *testing.T) string {
	t.Helper()
	for _, p := range []string{os.Getenv("PQCHECK_OPENSSL"), "/opt/homebrew/bin/openssl", "/usr/local/bin/openssl", "/usr/bin/openssl"} {
		if p == "" {
			continue
		}
		if _, err := os.Stat(p); err != nil {
			continue
		}
		if exec.Command(p, "genpkey", "-algorithm", "ML-KEM-768").Run() == nil {
			return p
		}
	}
	if os.Getenv("PQCHECK_REQUIRE_PQ") == "1" {
		t.Fatal("PQCHECK_REQUIRE_PQ=1 but no openssl with ML-KEM support was found")
	}
	t.Skip("no openssl with ML-KEM support (3.5 or later)")
	return ""
}

// serverCert makes a self-signed P-384 certificate for 127.0.0.1 and writes
// it as a bundle, so the chain verifies as private PKI.
func serverCert(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "pqcheck test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, bundle
}

// serve accepts connections until the test ends. handle runs per connection.
func serve(t *testing.T, handle func(net.Conn)) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				handle(c)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func tlsHandler(cfg *tls.Config) func(net.Conn) {
	return func(c net.Conn) {
		tc := tls.Server(c, cfg)
		if tc.Handshake() == nil {
			// Let the client read the session, then close.
			_, _ = tc.Read(make([]byte, 1))
		}
	}
}

func hasAction(actions []string, sub string) bool {
	for _, a := range actions {
		if strings.Contains(a, sub) {
			return true
		}
	}
	return false
}

func TestE2EHybridServer(t *testing.T) {
	bin := pqOpenSSL(t)
	cert, bundle := serverCert(t)
	port := serve(t, tlsHandler(&tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.MLKEM1024, tls.X25519},
	}))
	h, err := One(context.Background(), fmt.Sprintf("tls://127.0.0.1:%d", port), Options{
		Timeout: 5 * time.Second, OpenSSL: bin, Bundle: bundle, Legacy: true, Groups: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.Protocol, "1.3") || h.Group != "X25519MLKEM768" {
		t.Fatalf("negotiated %s %s", h.Protocol, h.Group)
	}
	if h.Score.Family != "pq-hybrid" || h.Score.Alarm {
		t.Fatalf("score %+v", h.Score)
	}
	if !h.VerifyOK || !h.HostnameOK || h.PublicWeb {
		t.Fatalf("verify ok=%v host=%v public=%v err=%s", h.VerifyOK, h.HostnameOK, h.PublicWeb, h.VerifyError)
	}
	if len(h.AcceptsOld) != 0 {
		t.Fatalf("false legacy alarm: %v %+v", h.AcceptsOld, h.Legacy)
	}
	if !h.AcceptsTLS12 {
		t.Fatalf("TLS 1.2 not detected: %+v", h.Legacy)
	}
	// The server allows exactly these two; a group it does not list must
	// not be reported, which is the false-positive direction.
	if want := []string{"X25519MLKEM768", "MLKEM1024"}; !slices.Equal(h.PQGroups, want) {
		t.Fatalf("pq groups %v, want %v (tries %+v)", h.PQGroups, want, h.GroupTries)
	}
}

func TestE2EClassicalServer(t *testing.T) {
	bin := pqOpenSSL(t)
	cert, bundle := serverCert(t)
	port := serve(t, tlsHandler(&tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519},
	}))
	h, err := One(context.Background(), fmt.Sprintf("tls://127.0.0.1:%d", port), Options{
		Timeout: 5 * time.Second, OpenSSL: bin, Bundle: bundle, Legacy: true, Groups: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if h.Group != "X25519" || h.Score.Family != "elliptic" {
		t.Fatalf("got %s %+v", h.Group, h.Score)
	}
	if len(h.PQGroups) != 0 || len(h.GroupTries) != len(pqGroups) {
		t.Fatalf("pq groups %v tries %d", h.PQGroups, len(h.GroupTries))
	}
	if hasAction(h.Score.Actions, "group preference") {
		t.Fatalf("preference action without PQ support: %v", h.Score.Actions)
	}
}

// A server that still takes TLS 1.0 is an alarm. This runs with LibreSSL
// too, since the legacy tries need no ML-KEM.
func TestE2ELegacyServer(t *testing.T) {
	bin := anyOpenSSL(t)
	cert, bundle := serverCert(t)
	port := serve(t, tlsHandler(&tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS10,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		},
	}))
	h, err := One(context.Background(), fmt.Sprintf("tls://127.0.0.1:%d", port), Options{
		Timeout: 5 * time.Second, OpenSSL: bin, Bundle: bundle, Legacy: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(h.AcceptsOld, "TLSv1.0") || !slices.Contains(h.AcceptsOld, "TLSv1.1") {
		t.Fatalf("accepts old %v, tries %+v", h.AcceptsOld, h.Legacy)
	}
	if !h.Score.Alarm {
		t.Fatalf("TLS 1.0 is not an alarm: %+v", h.Score)
	}
}

// rsaServerCert is serverCert with an RSA key, which static RSA key
// exchange needs.
func rsaServerCert(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "pqcheck rsa test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, bundle
}

// A server that takes TLS_RSA_WITH_AES_128_GCM_SHA256 has no forward
// secrecy. The cipher is AEAD, so only the RSA key exchange try sees it.
func TestE2ERSAKeyExchange(t *testing.T) {
	bin := anyOpenSSL(t)
	cert, bundle := rsaServerCert(t)
	port := serve(t, tlsHandler(&tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
		},
	}))
	h, err := One(context.Background(), fmt.Sprintf("tls://127.0.0.1:%d", port), Options{
		Timeout: 5 * time.Second, OpenSSL: bin, Bundle: bundle, Legacy: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(h.AcceptsOld, "AES128-GCM-SHA256 (RSA key exchange)") {
		t.Fatalf("accepts old %v, tries %+v", h.AcceptsOld, h.Legacy)
	}
	if !h.Score.Alarm || !hasAction(h.Score.Actions, "TLS_RSA_WITH_") {
		t.Fatalf("no RSA key exchange alarm: %+v", h.Score)
	}
	// TLS 1.2 was the negotiated protocol, so it is not tried again.
	if h.AcceptsTLS12 {
		t.Fatal("TLS 1.2 flagged as extra on a TLS 1.2 server")
	}
}

// A TLS 1.3-only server refuses the TLS 1.2 try.
func TestE2ETLS13Only(t *testing.T) {
	bin := anyOpenSSL(t)
	cert, bundle := serverCert(t)
	port := serve(t, tlsHandler(&tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	}))
	h, err := One(context.Background(), fmt.Sprintf("tls://127.0.0.1:%d", port), Options{
		Timeout: 5 * time.Second, OpenSSL: bin, Bundle: bundle, Legacy: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if h.AcceptsTLS12 || len(h.AcceptsOld) != 0 {
		t.Fatalf("tls12=%v old=%v tries %+v", h.AcceptsTLS12, h.AcceptsOld, h.Legacy)
	}
	if n := len(h.Legacy); n != 5 {
		t.Fatalf("%d legacy tries, want 5 with TLS 1.2", n)
	}
}

// fakeSMTPTLS speaks enough SMTP for the preflight and for s_client, then
// upgrades to TLS. With upgrade false it refuses STARTTLS with a 454.
func fakeSMTPTLS(cfg *tls.Config, upgrade bool) func(net.Conn) {
	return func(c net.Conn) {
		rd := bufio.NewReader(c)
		fmt.Fprint(c, "220 test.invalid ESMTP\r\n")
		for {
			line, err := rd.ReadString('\n')
			if err != nil {
				return
			}
			cmd := strings.ToUpper(strings.TrimSpace(line))
			switch {
			case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
				fmt.Fprint(c, "250-test.invalid\r\n250-PIPELINING\r\n250-STARTTLS\r\n250 8BITMIME\r\n")
			case cmd == "STARTTLS":
				if !upgrade {
					fmt.Fprint(c, "454 TLS not available\r\n")
					continue
				}
				fmt.Fprint(c, "220 go ahead\r\n")
				tlsHandler(cfg)(c)
				return
			case cmd == "QUIT":
				fmt.Fprint(c, "221 bye\r\n")
				return
			default:
				fmt.Fprint(c, "500 unknown\r\n")
			}
		}
	}
}

// The only offline check of the SMTP STARTTLS handshake path, which
// mx:// uses for every MX host.
func TestE2ESMTPStartTLS(t *testing.T) {
	bin := pqOpenSSL(t)
	cert, bundle := serverCert(t)
	port := serve(t, fakeSMTPTLS(&tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}, true))
	h, err := One(context.Background(), fmt.Sprintf("smtp://127.0.0.1:%d", port), Options{
		Timeout: 5 * time.Second, OpenSSL: bin, Bundle: bundle, Legacy: true, Groups: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if h.Mode != "starttls" || !strings.Contains(h.Protocol, "1.3") || h.Group != "X25519MLKEM768" {
		t.Fatalf("got mode=%s %s %s", h.Mode, h.Protocol, h.Group)
	}
	if h.Score.Family != "pq-hybrid" || h.Score.Alarm || !h.VerifyOK {
		t.Fatalf("score %+v verify=%v %s", h.Score, h.VerifyOK, h.VerifyError)
	}
	if !slices.Equal(h.PQGroups, []string{"X25519MLKEM768"}) || len(h.AcceptsOld) != 0 {
		t.Fatalf("pq %v old %v", h.PQGroups, h.AcceptsOld)
	}
}

// STARTTLS advertised, then refused: an error, not a plaintext alarm.
func TestE2ESMTPUpgradeRefused(t *testing.T) {
	bin := anyOpenSSL(t)
	cert, _ := serverCert(t)
	port := serve(t, fakeSMTPTLS(&tls.Config{Certificates: []tls.Certificate{cert}}, false))
	h, err := One(context.Background(), fmt.Sprintf("smtp://127.0.0.1:%d", port), Options{
		Timeout: 5 * time.Second, OpenSSL: bin,
	})
	if err == nil {
		t.Fatalf("no error, protocol %q score %+v", h.Protocol, h.Score)
	}
	if h.Protocol == "plaintext" {
		t.Fatalf("refused upgrade reported as plaintext: %v", err)
	}
}
