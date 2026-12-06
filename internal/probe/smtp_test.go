package probe

import (
	"bufio"
	"context"
	"errors"
	"fmt"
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
		if l, _ := rd.ReadString('\n'); strings.HasPrefix(l, "STARTTLS") {
			c.Write([]byte("454 4.7.0 TLS not available\r\n"))
		}
	}()
	a := ln.Addr().(*net.TCPAddr)
	return a.IP.String(), a.Port
}

func TestSMTPUpgrade(t *testing.T) {
	cases := []struct {
		name, greeting, ehlo string
		plain                bool // a plainError: no STARTTLS offered
		refused              bool // any other error
	}{
		// The fake answers STARTTLS with 454, so an offer ends in an error
		// that names the failed upgrade.
		{"starttls", "220 mx ESMTP\r\n", "250-mx\r\n250-SIZE 1000\r\n250 STARTTLS\r\n", false, true},
		{"lowercase", "220-mx\r\n220 ESMTP\r\n", "250-mx\r\n250 starttls\r\n", false, true},
		{"no starttls", "220 mx ESMTP\r\n", "250-mx\r\n250 SIZE 1000\r\n", true, false},
		{"blocked at greeting", "554 5.7.1 blocked\r\n", "", false, true},
		{"ehlo refused", "220 mx ESMTP\r\n", "550 5.7.1 go away\r\n", false, true},
		{"not smtp", "SSH-2.0-OpenSSH_10.6\r\n", "", false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			host, port := fakeSMTP(t, c.greeting, c.ehlo)
			conn, err := openConn(context.Background(), Target{Host: host, Port: port, StartTLS: "smtp"}, 3*time.Second)
			if conn != nil {
				conn.Close()
			}
			var pe *plainError
			if errors.As(err, &pe) != c.plain || (err != nil && !c.plain) != c.refused {
				t.Fatalf("err=%v", err)
			}
			if c.ehlo != "" && strings.Contains(strings.ToLower(c.ehlo), "starttls") && !strings.Contains(fmt.Sprint(err), "advertised STARTTLS") {
				t.Fatalf("offer then 454: err=%v", err)
			}
		})
	}
}

// A server that rejects us must be a warning, not a plaintext alarm.
func TestSMTPRejectIsNotPlaintext(t *testing.T) {
	tgt := func(host string, port int) Target {
		return Target{Host: host, Port: port, Mode: "starttls", StartTLS: "smtp", Display: "smtp://test"}
	}
	host, port := fakeSMTP(t, "554 5.7.1 blocked\r\n", "")
	h, err := probeTLS(context.Background(), tgt(host, port), Options{Timeout: 3 * time.Second})
	if err == nil || h.Protocol == "plaintext" || h.Score.Alarm {
		t.Fatalf("got %+v err=%v", h, err)
	}
	host, port = fakeSMTP(t, "220 mx\r\n", "250 mx\r\n")
	h, err = probeTLS(context.Background(), tgt(host, port), Options{Timeout: 3 * time.Second})
	if err != nil || h.Protocol != "plaintext" || !h.Score.Alarm {
		t.Fatalf("no-STARTTLS server: %+v err=%v", h, err)
	}
}
