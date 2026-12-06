package probe

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"unicode"
)

// A target ends up in ssh and openssl argv, and -f FILE makes targets
// file-supplied, so an accepted host must not look like a flag or carry
// whitespace or control characters.
func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"example.com", "example.com:443", "https://example.com", "ssh://u@h:2222",
		"smtp://mx.example:25", "[::1]:8443", "-oProxyCommand=x", "h:22", "mx://x",
		"tls://h:0", "a\x00b", "postgres://h", "x://h",
	} {
		f.Add(s, "")
	}
	f.Fuzz(func(t *testing.T, raw, sni string) {
		tg, err := Parse(raw, sni)
		if err != nil {
			return
		}
		if tg.Host == "" || strings.HasPrefix(tg.Host, "-") {
			t.Fatalf("accepted host %q from %q", tg.Host, raw)
		}
		for _, r := range tg.Host {
			if unicode.IsSpace(r) || unicode.IsControl(r) {
				t.Fatalf("host %q from %q has a space or control character", tg.Host, raw)
			}
		}
		if tg.Port < 1 || tg.Port > 65535 {
			t.Fatalf("port %d from %q", tg.Port, raw)
		}
		if tg.Mode == "" {
			t.Fatalf("no mode for %q", raw)
		}
		if tg.Mode == "starttls" && tg.StartTLS == "" {
			t.Fatalf("starttls without protocol for %q", raw)
		}
	})
}

func FuzzParseOpenSSL(f *testing.F) {
	f.Add("Protocol  : TLSv1.3\nCipher    : TLS_AES_128_GCM_SHA256\nNegotiated TLS1.3 group: X25519MLKEM768\n", "")
	f.Add("New, (NONE), Cipher is (NONE)\n    Protocol  : TLSv1\n    Cipher    : 0000\n", "")
	f.Add("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\nServer certificate\n", "Verify return code: 0 (ok)")
	f.Fuzz(func(t *testing.T, stdout, stderr string) {
		r := ParseOpenSSL(stdout, stderr)
		if r.Accepted && (!realCipher(r.Cipher) || r.Protocol == "") {
			t.Fatalf("accepted with cipher %q protocol %q", r.Cipher, r.Protocol)
		}
		_ = STARTTLSRefused(stdout, stderr)
	})
}

func FuzzParseSSHDebug(f *testing.F) {
	f.Add("debug1: kex: algorithm: mlkem768x25519-sha256\ndebug1: kex: host key algorithm: ssh-ed25519\n")
	f.Add("debug2: peer server KEXINIT proposal\ndebug2: KEX algorithms: curve25519-sha256,diffie-hellman-group1-sha1\n")
	f.Fuzz(func(t *testing.T, text string) {
		_ = ParseSSHDebug(text)
	})
}

// readSMTP must stop at 100 lines and at the reader's buffer size, so a
// hostile server cannot make it buffer without limit.
func FuzzReadSMTP(f *testing.F) {
	f.Add("220 hi\r\n")
	f.Add("250-a\r\n250-STARTTLS\r\n250 ok\r\n")
	f.Add("250-" + strings.Repeat("x", 5000) + "\r\n")
	f.Add(strings.Repeat("250-x\r\n", 150))
	f.Add("25")
	f.Add("-10 sign\r\n") // Atoi took this as code -10
	f.Add("+25 sign\r\n")
	f.Fuzz(func(t *testing.T, in string) {
		rd := bufio.NewReaderSize(strings.NewReader(in), 1024)
		r, err := readSMTP(rd)
		if len(r.Lines) > 100 {
			t.Fatalf("%d lines", len(r.Lines))
		}
		for _, l := range r.Lines {
			if len(l) > 1000 {
				t.Fatalf("line of %d bytes", len(l))
			}
		}
		if err == nil && (r.Code < 0 || r.Code > 999) {
			t.Fatalf("code %d", r.Code)
		}
	})
}

func FuzzReadTDS(f *testing.F) {
	f.Add([]byte{0x04, 0x01, 0x00, 0x0b, 0, 0, 1, 0, 0x01, 0x00, 0x00})
	f.Add([]byte{0x04, 0x01, 0xff, 0xff, 0, 0, 1, 0})
	f.Add([]byte{0x04})
	f.Fuzz(func(t *testing.T, in []byte) {
		a, b := net.Pipe()
		defer a.Close()
		go func() {
			_, _ = b.Write(in)
			b.Close()
		}()
		pkt, err := readTDS(a)
		if err == nil {
			if len(pkt) < 8 || len(pkt) > 1<<20 {
				t.Fatalf("packet of %d bytes", len(pkt))
			}
			_, _ = encryptionByte(pkt)
		}
	})
}
