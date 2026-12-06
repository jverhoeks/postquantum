package probe

import (
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

// fakeSMTP serves one connection with the given greeting and EHLO reply.
func fakeSMTP(t *testing.T, greeting, ehlo string) (string, int) {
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
		rd := bufio.NewReader(c)
		c.Write([]byte(greeting))
		if !strings.HasPrefix(greeting, "220") {
			return
		}
		if _, err := rd.ReadString('\n'); err != nil {
			return
		}
		c.Write([]byte(ehlo))
		rd.ReadString('\n')
	}()
	a := ln.Addr().(*net.TCPAddr)
	return a.IP.String(), a.Port
}

func TestSMTPPreflight(t *testing.T) {
	cases := []struct {
		name, greeting, ehlo string
		offers, wantErr      bool
	}{
		{"starttls", "220 mx ESMTP\r\n", "250-mx\r\n250-SIZE 1000\r\n250 STARTTLS\r\n", true, false},
		{"lowercase", "220-mx\r\n220 ESMTP\r\n", "250-mx\r\n250 starttls\r\n", true, false},
		{"no starttls", "220 mx ESMTP\r\n", "250-mx\r\n250 SIZE 1000\r\n", false, false},
		{"blocked at greeting", "554 5.7.1 blocked\r\n", "", false, true},
		{"ehlo refused", "220 mx ESMTP\r\n", "550 5.7.1 go away\r\n", false, true},
		{"not smtp", "SSH-2.0-OpenSSH_10.6\r\n", "", false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			host, port := fakeSMTP(t, c.greeting, c.ehlo)
			offers, err := smtpPreflight(context.Background(), host, port, 3*time.Second)
			if (err != nil) != c.wantErr || offers != c.offers {
				t.Fatalf("offers=%v err=%v", offers, err)
			}
		})
	}
}

// A server that rejects us must be a warning, not a plaintext alarm.
func TestSMTPRejectIsNotPlaintext(t *testing.T) {
	host, port := fakeSMTP(t, "554 5.7.1 blocked\r\n", "")
	h, err := probeOpenSSL(context.Background(), Target{Host: host, Port: port, Mode: "starttls", StartTLS: "smtp", Display: "smtp://test"}, Options{Timeout: 3 * time.Second}, false)
	if err == nil || h.Protocol == "plaintext" || h.Score.Alarm {
		t.Fatalf("got %+v err=%v", h, err)
	}
	host, port = fakeSMTP(t, "220 mx\r\n", "250 mx\r\n")
	h, err = probeOpenSSL(context.Background(), Target{Host: host, Port: port, Mode: "starttls", StartTLS: "smtp", Display: "smtp://test"}, Options{Timeout: 3 * time.Second}, false)
	if err != nil || h.Protocol != "plaintext" || !h.Score.Alarm {
		t.Fatalf("no-STARTTLS server: %+v err=%v", h, err)
	}
}
