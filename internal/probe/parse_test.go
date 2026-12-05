package probe

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func TestParseTarget(t *testing.T) {
	cases := []struct {
		in, mode, host string
		port           int
	}{
		{"https://example.com", "tls", "example.com", 443},
		{"https://user:pass@example.com/x", "tls", "example.com", 443},
		{"smtp://mail.example", "starttls", "mail.example", 587},
		{"postgres://db.example", "starttls", "db.example", 5432},
		{"ssh://git.example:2222", "ssh", "git.example", 2222},
		{"rediss://cache.example", "tls", "cache.example", 6379},
		{"10.0.0.5", "tls", "10.0.0.5", 443},
		{"example.com:853", "tls", "example.com", 853},
		{"mssql://db.example", "tds", "db.example", 1433},
	}
	for _, tc := range cases {
		got, err := Parse(tc.in, "")
		if err != nil {
			t.Fatalf("%s: %v", tc.in, err)
		}
		if got.Mode != tc.mode || got.Host != tc.host || got.Port != tc.port {
			t.Fatalf("%s -> %+v", tc.in, got)
		}
		if strings.Contains(got.Display, "pass") || strings.Contains(got.Display, "user:") {
			t.Fatalf("userinfo leaked: %s", got.Display)
		}
	}
	if _, err := Parse("example.com:22", ""); err == nil {
		t.Fatal("port 22 should ask for ssh://")
	}
	if _, err := Parse("-bad.example", ""); err == nil {
		t.Fatal("leading dash should be refused")
	}
	if _, err := Parse("bad host", ""); err == nil {
		t.Fatal("whitespace should be refused")
	}
	ip, err := Parse("https://10.1.1.1", "")
	if err != nil {
		t.Fatal(err)
	}
	if ip.SNI != "" {
		t.Fatalf("IP should not get SNI, got %q", ip.SNI)
	}
}

func TestParseSSHDebug(t *testing.T) {
	text := `
debug1: Remote protocol version 2.0, remote software version 91c8027f
debug2: local client KEXINIT proposal
debug2: KEX algorithms: mlkem768x25519-sha256,curve25519-sha256
debug2: host key algorithms: ssh-ed25519
debug2: peer server KEXINIT proposal
debug2: KEX algorithms: mlkem768x25519-sha256,diffie-hellman-group1-sha1
debug2: host key algorithms: ssh-ed25519,ssh-rsa
debug2: ciphers ctos: aes128-ctr,aes128-cbc
debug1: kex: algorithm: mlkem768x25519-sha256
debug1: kex: host key algorithm: ssh-ed25519
debug1: kex: server->client cipher: chacha20-poly1305@openssh.com MAC: <implicit> compression: none
debug2: KEX algorithms: mlkem768x25519-sha256,curve25519-sha256
`
	d := ParseSSHDebug(text)
	if d.Kex != "mlkem768x25519-sha256" || d.HostKey != "ssh-ed25519" || d.Cipher != "chacha20-poly1305@openssh.com" {
		t.Fatalf("%+v", d)
	}
	if d.Software != "91c8027f" {
		t.Fatalf("software %q", d.Software)
	}
	joined := strings.Join(d.ServerOffered, ",")
	if !strings.Contains(joined, "ssh-rsa") || !strings.Contains(joined, "group1") || !strings.Contains(joined, "aes128-cbc") {
		t.Fatalf("server offer %v", d.ServerOffered)
	}
	if strings.Contains(strings.Join(d.ClientOffered, ","), "group1") {
		t.Fatal("client list picked up the later repeat or the server group1 line")
	}
}

func TestParseOpenSSL(t *testing.T) {
	stdout := `
-----BEGIN CERTIFICATE-----
AAAA
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
BBBB
-----END CERTIFICATE-----
Server certificate
-----BEGIN CERTIFICATE-----
AAAA
-----END CERTIFICATE-----
Protocol  : TLSv1.3
Cipher    : TLS_AES_256_GCM_SHA384
Negotiated TLS1.3 group: X25519MLKEM768
Verify return code: 0 (ok)
`
	r := ParseOpenSSL(stdout, "")
	if !r.Accepted || !r.VerifyOK || r.Group != "X25519MLKEM768" || r.Protocol != "TLSv1.3" {
		t.Fatalf("%+v", r)
	}
	if strings.Count(r.PEM, "BEGIN CERTIFICATE") != 2 {
		t.Fatalf("pem dup: %s", r.PEM)
	}
	old := ParseOpenSSL("New, TLSv1/SSLv3, Cipher is ECDHE-ECDSA-AES128-SHA\n", "")
	if !old.Accepted || old.Protocol != "TLSv1" {
		t.Fatalf("%+v", old)
	}
}

func TestTDSPreloginAndHandshake(t *testing.T) {
	pkt := prelogin()
	enc, ok := encryptionByte(pkt)
	if !ok || enc != 1 {
		t.Fatalf("client prelogin enc %v %d", ok, enc)
	}
	off := preloginEnc(0)
	enc, ok = encryptionByte(off)
	if !ok || enc != 0 {
		t.Fatalf("off %v %d", ok, enc)
	}

	leaf, der := testCert(t)
	_ = leaf
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		if _, err := readTDS(c); err != nil {
			return
		}
		resp := append([]byte{}, pkt...)
		resp[0] = 0x04
		if _, err := c.Write(resp); err != nil {
			return
		}
		tls.Server(c, &tls.Config{
			Certificates: []tls.Certificate{{
				Certificate: [][]byte{der},
				PrivateKey:  leaf,
			}},
		}).Handshake()
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	fmtSscan(portStr, &port)
	h, err := probeMSSQL(t.Context(), Target{Host: host, Port: port, Display: "mssql://local", Mode: "tds", SNI: "localhost"}, Options{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if h.Protocol == "" || len(h.Certs) == 0 {
		t.Fatalf("%+v", h)
	}
}

func testCert(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return key, der
}

func fmtSscan(s string, n *int) {
	for _, c := range s {
		*n = *n*10 + int(c-'0')
	}
}
