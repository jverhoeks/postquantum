package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// Each fake speaks the plaintext part of one protocol, then hands the
// connection to a TLS server. offer false plays a server without TLS.
type fakeUpgrade func(c net.Conn, rd *bufio.Reader, offer bool) bool

var fakes = map[string]fakeUpgrade{
	"ftp": func(c net.Conn, rd *bufio.Reader, offer bool) bool {
		fmt.Fprint(c, "220 ftp ready\r\n")
		rd.ReadString('\n')
		if !offer {
			fmt.Fprint(c, "502 no\r\n")
			return false
		}
		fmt.Fprint(c, "234 go\r\n")
		return true
	},
	"imap": func(c net.Conn, rd *bufio.Reader, offer bool) bool {
		fmt.Fprint(c, "* OK IMAP4rev1 ready\r\n")
		rd.ReadString('\n')
		caps := "IMAP4rev1 LOGINDISABLED"
		if offer {
			caps += " STARTTLS"
		}
		fmt.Fprintf(c, "* CAPABILITY %s\r\na1 OK done\r\n", caps)
		if !offer {
			return false
		}
		rd.ReadString('\n')
		fmt.Fprint(c, "a2 OK begin TLS\r\n")
		return true
	},
	"pop3": func(c net.Conn, rd *bufio.Reader, offer bool) bool {
		fmt.Fprint(c, "+OK pop3 ready\r\n")
		rd.ReadString('\n')
		if !offer {
			fmt.Fprint(c, "-ERR no\r\n")
			return false
		}
		fmt.Fprint(c, "+OK begin TLS\r\n")
		return true
	},
	"ldap": func(c net.Conn, rd *bufio.Reader, offer bool) bool {
		req := make([]byte, len(ldapStartTLS))
		if _, err := io.ReadFull(rd, req); err != nil {
			return false
		}
		code := byte(0)
		if !offer {
			code = 2 // protocolError
		}
		c.Write([]byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, code, 0x04, 0x00, 0x04, 0x00})
		return offer
	},
	"postgres": func(c net.Conn, rd *bufio.Reader, offer bool) bool {
		io.ReadFull(rd, make([]byte, 8))
		if !offer {
			c.Write([]byte("N"))
			return false
		}
		c.Write([]byte("S"))
		return true
	},
	"mysql": func(c net.Conn, rd *bufio.Reader, offer bool) bool {
		caps := uint16(mysqlProtocol41 | mysqlSecureConn)
		if offer {
			caps |= mysqlSSL
		}
		p := append([]byte{10}, "8.4.0\x00"...)
		p = append(p, 1, 0, 0, 0)
		p = append(p, "abcdefgh\x00"...)
		p = binary.LittleEndian.AppendUint16(p, caps)
		p = append(p, 0x21, 2, 0, 0, 0)
		hdr := []byte{byte(len(p)), 0, 0, 0}
		c.Write(append(hdr, p...))
		if !offer {
			return false
		}
		req := make([]byte, 36)
		if _, err := io.ReadFull(rd, req); err != nil || req[3] != 1 {
			return false
		}
		return true
	},
}

// bufConn reads through the fake's buffered reader.
type bufConn struct {
	net.Conn
	rd *bufio.Reader
}

func (b bufConn) Read(p []byte) (int, error) { return b.rd.Read(p) }

func TestStartTLSUpgrades(t *testing.T) {
	cert, bundle := serverCert(t)
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	for proto, fake := range fakes {
		for _, offer := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s offer=%v", proto, offer), func(t *testing.T) {
				port := serve(t, func(c net.Conn) {
					rd := bufio.NewReader(c)
					if fake(c, rd, offer) {
						// A MySQL client sends its ClientHello right
						// after SSLRequest, so it may already sit in rd.
						tlsHandler(cfg)(bufConn{c, rd})
						return
					}
					io.Copy(io.Discard, rd)
				})
				tgt := Target{Host: "127.0.0.1", Port: port, Mode: "starttls", StartTLS: proto, Display: proto + "://test"}
				h, err := probeTLS(context.Background(), tgt, Options{Timeout: 3 * time.Second, Bundle: bundle})
				switch {
				case offer:
					if err != nil || !strings.Contains(h.Protocol, "1.3") || !h.VerifyOK {
						t.Fatalf("protocol %q verify %v err=%v", h.Protocol, h.VerifyOK, err)
					}
				case proto == "imap" || proto == "postgres" || proto == "mysql":
					// The server said plainly it has no TLS.
					if err != nil || h.Protocol != "plaintext" {
						t.Fatalf("protocol %q err=%v", h.Protocol, err)
					}
				default:
					// A refused command is not proof of plaintext.
					if err == nil || h.Protocol == "plaintext" {
						t.Fatalf("protocol %q err=%v", h.Protocol, err)
					}
				}
			})
		}
	}
}

// Bytes after the "go ahead" belong to the TLS stream; a server that
// sends them early is refused rather than parsed as TLS.
func TestStartTLSExtraBytes(t *testing.T) {
	port := serve(t, func(c net.Conn) {
		rd := bufio.NewReader(c)
		fmt.Fprint(c, "+OK ready\r\n")
		rd.ReadString('\n')
		fmt.Fprint(c, "+OK go\r\nEXTRA\r\n")
		io.Copy(io.Discard, rd)
	})
	_, err := openConn(context.Background(), Target{Host: "127.0.0.1", Port: port, StartTLS: "pop3"}, 3*time.Second)
	if err == nil || !strings.Contains(err.Error(), "before the TLS handshake") {
		t.Fatalf("err=%v", err)
	}
}
