package probe

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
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

// kexinit builds an SSH_MSG_KEXINIT payload from ten name-lists.
func kexinit(lists ...string) []byte {
	p := append([]byte{20}, make([]byte, 16)...)
	for len(lists) < 10 {
		lists = append(lists, "")
	}
	for _, l := range lists {
		p = binary.BigEndian.AppendUint32(p, uint32(len(l)))
		p = append(p, l...)
	}
	return append(p, 0, 0, 0, 0, 0)
}

func TestParseKEXINIT(t *testing.T) {
	k, err := ParseKEXINIT(kexinit(
		"mlkem768x25519-sha256,diffie-hellman-group1-sha1,ext-info-s,kex-strict-s-v00@openssh.com",
		"ssh-ed25519,ssh-rsa",
		"aes128-ctr,aes128-cbc",
		"chacha20-poly1305@openssh.com,aes128-ctr",
	))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(k.Kex, ",") != "mlkem768x25519-sha256,diffie-hellman-group1-sha1" {
		t.Fatalf("kex %v", k.Kex)
	}
	if len(k.HostKey) != 2 || k.CiphersCtoS[1] != "aes128-cbc" || k.CiphersStoC[0] != "chacha20-poly1305@openssh.com" {
		t.Fatalf("%+v", k)
	}
	for _, bad := range [][]byte{nil, {21}, kexinit()[:20], append(kexinit()[:17], 0xff, 0xff, 0xff, 0xff)} {
		if _, err := ParseKEXINIT(bad); err == nil {
			t.Fatalf("accepted %x", bad)
		}
	}
}

func TestReadSSHBanner(t *testing.T) {
	cases := []struct{ in, want string }{
		{"SSH-2.0-OpenSSH_10.2 Debian\r\n", "OpenSSH_10.2"},
		{"hello\r\nwelcome\r\nSSH-1.99-old\r\n", "old"},
		{"SSH-1.5-ancient\r\n", ""},
		{"SSH-2.0\r\n", ""},
		{strings.Repeat("x", 300) + "\n", ""},
		{strings.Repeat("motd\n", 40), ""},
	}
	for _, c := range cases {
		got, err := readSSHBanner(bufio.NewReader(strings.NewReader(c.in)))
		if got != c.want || (c.want == "") != (err != nil) {
			t.Errorf("%q: got %q err=%v", clip(c.in, 30), got, err)
		}
	}
}

// fakeSSH sends a banner and one KEXINIT packet, as a server does before
// any authentication.
func fakeSSH(t *testing.T, payload []byte) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		pad := 4
		pkt := binary.BigEndian.AppendUint32(nil, uint32(len(payload)+pad+1))
		pkt = append(pkt, byte(pad))
		pkt = append(pkt, payload...)
		pkt = append(pkt, make([]byte, pad)...)
		c.Write([]byte("SSH-2.0-OpenSSH_10.2\r\n"))
		c.Write(pkt)
		io.Copy(io.Discard, c)
	}()
	a := ln.Addr().(*net.TCPAddr)
	return a.IP.String(), a.Port
}

func TestProbeSSH(t *testing.T) {
	host, port := fakeSSH(t, kexinit(
		"curve25519-sha256,mlkem768x25519-sha256,diffie-hellman-group1-sha1,ext-info-s",
		"rsa-sha2-512,ssh-ed25519,ssh-rsa",
		"aes256-ctr,aes128-cbc",
		"aes256-ctr,chacha20-poly1305@openssh.com",
	))
	h, err := probeSSH(context.Background(), Target{Host: host, Port: port, Display: "ssh://test"}, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	// The client's preference wins, not the server's order.
	if h.Group != "mlkem768x25519-sha256" || h.HostKey != "ssh-ed25519" || h.Cipher != "chacha20-poly1305@openssh.com" {
		t.Fatalf("%+v", h)
	}
	if h.RemoteSoftware != "OpenSSH_10.2" {
		t.Fatalf("software %q", h.RemoteSoftware)
	}
	old := strings.Join(h.AcceptsOld, ",")
	if !strings.Contains(old, "group1") || !strings.Contains(old, "ssh-rsa") || !strings.Contains(old, "aes128-cbc") {
		t.Fatalf("accepts old %v", h.AcceptsOld)
	}

	host, port = fakeSSH(t, kexinit("diffie-hellman-group1-sha1", "ssh-rsa", "3des-cbc", "3des-cbc"))
	if _, err := probeSSH(context.Background(), Target{Host: host, Port: port}, 3*time.Second); err == nil || !strings.Contains(err.Error(), "share no key exchange") {
		t.Fatalf("err=%v", err)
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
