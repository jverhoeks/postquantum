package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// plainError means the server said it does not do TLS on this port. The
// caller scores that as plaintext. Every other error is a failed probe.
type plainError struct{ detail string }

func (e *plainError) Error() string { return e.detail }

// refusedError means the server turned the upgrade down without saying it
// has no TLS, so plaintext is not proven.
type refusedError struct{ detail string }

func (e *refusedError) Error() string { return e.detail }

// tlsHandshakeError is a failure inside the TLS handshake itself, after
// the TCP connection and any STARTTLS upgrade worked. Only this kind of
// failure is handed to openssl, which knows algorithms Go does not.
type tlsHandshakeError struct{ err error }

func (e *tlsHandshakeError) Error() string { return e.err.Error() }
func (e *tlsHandshakeError) Unwrap() error { return e.err }

// openConn dials the target and, for a STARTTLS protocol, speaks the
// plaintext part until the server is ready for a TLS ClientHello. The
// returned connection has a deadline of timeout from now.
func openConn(ctx context.Context, t Target, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(t.Host, strconv.Itoa(t.Port)))
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if t.StartTLS == "" {
		return conn, nil
	}
	if err := startTLS(conn, t.StartTLS); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// startTLS runs the upgrade for one protocol. Replies are read through a
// small buffered reader, and nothing may be left in it afterwards: bytes
// after the "go ahead" would belong to the TLS stream.
func startTLS(conn net.Conn, proto string) error {
	rd := bufio.NewReaderSize(conn, 4096)
	var err error
	switch proto {
	case "smtp":
		err = smtpUpgrade(conn, rd)
	case "imap":
		err = imapUpgrade(conn, rd)
	case "pop3":
		err = pop3Upgrade(conn, rd)
	case "ftp":
		err = ftpUpgrade(conn, rd)
	case "ldap":
		err = ldapUpgrade(conn, rd)
	case "postgres":
		err = postgresUpgrade(conn, rd)
	case "mysql":
		err = mysqlUpgrade(conn, rd)
	default:
		return fmt.Errorf("STARTTLS for %q is not supported", proto)
	}
	if err != nil {
		return err
	}
	if rd.Buffered() > 0 {
		return fmt.Errorf("the %s server sent data before the TLS handshake", strings.ToUpper(proto))
	}
	return nil
}

// smtpUpgrade reads the greeting and EHLO reply, then asks for STARTTLS.
// Only a 250 EHLO reply without STARTTLS counts as plaintext. A refused
// greeting or EHLO is an error, because it says nothing about TLS.
func smtpUpgrade(conn net.Conn, rd *bufio.Reader) error {
	greet, err := readSMTP(rd)
	if err != nil {
		return fmt.Errorf("no SMTP greeting: %w", err)
	}
	if greet.Code != 220 {
		return fmt.Errorf("the server refused the session at greeting: %d %s", greet.Code, greet.text())
	}
	name := ehloName()
	if name == "" {
		name = "mail.example.com" // the same default openssl s_client uses
	}
	if _, err := fmt.Fprintf(conn, "EHLO %s\r\n", name); err != nil {
		return err
	}
	ehlo, err := readSMTP(rd)
	if err != nil {
		return fmt.Errorf("no EHLO reply: %w", err)
	}
	if ehlo.Code != 250 {
		return fmt.Errorf("the server refused EHLO %s: %d %s. Set PQCHECK_EHLO to a name it accepts", name, ehlo.Code, ehlo.text())
	}
	offers := false
	for _, l := range ehlo.Lines {
		if strings.EqualFold(strings.Fields(l + " x")[0], "STARTTLS") {
			offers = true
		}
	}
	if !offers {
		_, _ = conn.Write([]byte("QUIT\r\n"))
		return &plainError{"The SMTP server answered EHLO without STARTTLS. Mail on this port stays plaintext."}
	}
	if _, err := conn.Write([]byte("STARTTLS\r\n")); err != nil {
		return err
	}
	r, err := readSMTP(rd)
	if err != nil {
		return fmt.Errorf("no STARTTLS reply: %w", err)
	}
	if r.Code != 220 {
		return fmt.Errorf("the SMTP server advertised STARTTLS but the upgrade failed: %d %s", r.Code, r.text())
	}
	return nil
}

// ftpUpgrade sends AUTH TLS after the greeting. FTP replies have the same
// shape as SMTP replies.
func ftpUpgrade(conn net.Conn, rd *bufio.Reader) error {
	greet, err := readSMTP(rd)
	if err != nil {
		return fmt.Errorf("no FTP greeting: %w", err)
	}
	if greet.Code != 220 {
		return fmt.Errorf("the FTP server refused the session: %d %s", greet.Code, greet.text())
	}
	if _, err := conn.Write([]byte("AUTH TLS\r\n")); err != nil {
		return err
	}
	r, err := readSMTP(rd)
	if err != nil {
		return fmt.Errorf("no AUTH TLS reply: %w", err)
	}
	if r.Code != 234 {
		return &refusedError{fmt.Sprintf("the FTP server refused AUTH TLS: %d %s", r.Code, r.text())}
	}
	return nil
}

// readLine reads one CRLF line of at most the reader's buffer size.
func readLine(rd *bufio.Reader) (string, error) {
	raw, err := rd.ReadSlice('\n')
	if err == bufio.ErrBufferFull {
		return "", fmt.Errorf("line longer than %d bytes", rd.Size())
	}
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(raw), "\r\n"), nil
}

// imapUpgrade checks CAPABILITY for STARTTLS, then sends it. A server
// whose capabilities lack STARTTLS is plaintext.
func imapUpgrade(conn net.Conn, rd *bufio.Reader) error {
	greet, err := readLine(rd)
	if err != nil {
		return fmt.Errorf("no IMAP greeting: %w", err)
	}
	up := strings.ToUpper(greet)
	if !strings.HasPrefix(up, "* OK") && !strings.HasPrefix(up, "* PREAUTH") {
		return fmt.Errorf("the IMAP server refused the session: %s", clip(greet, 120))
	}
	caps := up
	if _, err := conn.Write([]byte("a1 CAPABILITY\r\n")); err != nil {
		return err
	}
	status, lines, err := imapTagged(rd, "a1")
	if err != nil {
		return err
	}
	if status == "OK" {
		caps += " " + strings.ToUpper(strings.Join(lines, " "))
		if !strings.Contains(caps, "STARTTLS") {
			return &plainError{"The IMAP server does not list STARTTLS. Mail on this port stays plaintext."}
		}
	}
	if _, err := conn.Write([]byte("a2 STARTTLS\r\n")); err != nil {
		return err
	}
	status, lines, err = imapTagged(rd, "a2")
	if err != nil {
		return err
	}
	if status != "OK" {
		return &refusedError{"the IMAP server refused STARTTLS: " + clip(strings.Join(lines, " / "), 160)}
	}
	return nil
}

// imapTagged reads lines until the tagged reply and returns its status
// (OK, NO, BAD) and every line read.
func imapTagged(rd *bufio.Reader, tag string) (string, []string, error) {
	var lines []string
	for i := 0; i < 50; i++ {
		l, err := readLine(rd)
		if err != nil {
			return "", lines, fmt.Errorf("IMAP reply: %w", err)
		}
		lines = append(lines, l)
		if rest, ok := strings.CutPrefix(l, tag+" "); ok {
			return strings.ToUpper(strings.Fields(rest + " x")[0]), lines, nil
		}
	}
	return "", lines, errors.New("IMAP reply has too many lines")
}

func pop3Upgrade(conn net.Conn, rd *bufio.Reader) error {
	greet, err := readLine(rd)
	if err != nil {
		return fmt.Errorf("no POP3 greeting: %w", err)
	}
	if !strings.HasPrefix(greet, "+OK") {
		return fmt.Errorf("the POP3 server refused the session: %s", clip(greet, 120))
	}
	if _, err := conn.Write([]byte("STLS\r\n")); err != nil {
		return err
	}
	r, err := readLine(rd)
	if err != nil {
		return fmt.Errorf("no STLS reply: %w", err)
	}
	if !strings.HasPrefix(r, "+OK") {
		return &refusedError{"the POP3 server refused STLS: " + clip(r, 120)}
	}
	return nil
}

// ldapStartTLS is an LDAPMessage with message ID 1 and an ExtendedRequest
// for the StartTLS OID 1.3.6.1.4.1.1466.20037 (RFC 4511, section 4.14).
var ldapStartTLS = append([]byte{0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16}, "1.3.6.1.4.1.1466.20037"...)

func ldapUpgrade(conn net.Conn, rd *bufio.Reader) error {
	if _, err := conn.Write(ldapStartTLS); err != nil {
		return err
	}
	msg, err := readBER(rd, 0x30, 8192)
	if err != nil {
		return fmt.Errorf("LDAP reply: %w", err)
	}
	code, err := ldapResultCode(msg)
	if err != nil {
		return err
	}
	if code != 0 {
		return &refusedError{fmt.Sprintf("the LDAP server refused StartTLS with result code %d", code)}
	}
	return nil
}

// readBER reads one BER element with the given tag and returns its body.
func readBER(rd io.Reader, tag byte, max int) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(rd, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != tag {
		return nil, fmt.Errorf("tag 0x%02x, want 0x%02x", hdr[0], tag)
	}
	n := int(hdr[1])
	if n&0x80 != 0 {
		k := n & 0x7f
		if k == 0 || k > 3 {
			return nil, errors.New("bad BER length")
		}
		var lb [3]byte
		if _, err := io.ReadFull(rd, lb[:k]); err != nil {
			return nil, err
		}
		n = 0
		for _, b := range lb[:k] {
			n = n<<8 | int(b)
		}
	}
	if n > max {
		return nil, fmt.Errorf("BER element of %d bytes is too long", n)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(rd, body); err != nil {
		return nil, err
	}
	return body, nil
}

// berNext splits the first element off b.
func berNext(b []byte) (tag byte, body, rest []byte, err error) {
	if len(b) < 2 {
		return 0, nil, nil, errors.New("short BER element")
	}
	tag, n, off := b[0], int(b[1]), 2
	if n&0x80 != 0 {
		k := n & 0x7f
		if k == 0 || k > 3 || len(b) < 2+k {
			return 0, nil, nil, errors.New("bad BER length")
		}
		n = 0
		for _, c := range b[2 : 2+k] {
			n = n<<8 | int(c)
		}
		off = 2 + k
	}
	if n > len(b)-off {
		return 0, nil, nil, errors.New("BER element runs past its parent")
	}
	return tag, b[off : off+n], b[off+n:], nil
}

// ldapResultCode reads the resultCode of an ExtendedResponse body.
func ldapResultCode(msg []byte) (int, error) {
	tag, _, rest, err := berNext(msg) // messageID
	if err != nil || tag != 0x02 {
		return 0, errors.New("LDAP reply has no message ID")
	}
	tag, op, _, err := berNext(rest)
	if err != nil || tag != 0x78 {
		return 0, errors.New("LDAP reply is not an ExtendedResponse")
	}
	tag, code, _, err := berNext(op)
	if err != nil || tag != 0x0a || len(code) != 1 {
		return 0, errors.New("LDAP reply has no result code")
	}
	return int(code[0]), nil
}

// postgresUpgrade sends SSLRequest. The server answers one byte: S for
// TLS, N for no TLS.
func postgresUpgrade(conn net.Conn, rd *bufio.Reader) error {
	if _, err := conn.Write([]byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}); err != nil {
		return err
	}
	b, err := rd.ReadByte()
	if err != nil {
		return fmt.Errorf("no SSLRequest reply: %w", err)
	}
	switch b {
	case 'S':
		return nil
	case 'N':
		return &plainError{"The PostgreSQL server answered N to SSLRequest: it does not support TLS. Traffic on this port stays plaintext."}
	}
	return fmt.Errorf("unexpected SSLRequest reply 0x%02x", b)
}

// MySQL capability flags used in the SSLRequest packet.
const (
	mysqlLongPassword = 0x00000001
	mysqlProtocol41   = 0x00000200
	mysqlSSL          = 0x00000800
	mysqlSecureConn   = 0x00008000
)

// mysqlUpgrade reads the server handshake and sends an SSLRequest when the
// server sets CLIENT_SSL.
func mysqlUpgrade(conn net.Conn, rd *bufio.Reader) error {
	seq, payload, err := readMySQLPacket(rd)
	if err != nil {
		return fmt.Errorf("no MySQL handshake: %w", err)
	}
	caps, charset, err := mysqlServerCaps(payload)
	if err != nil {
		return err
	}
	if caps&mysqlSSL == 0 {
		return &plainError{"The MySQL server does not support TLS. Traffic on this port stays plaintext."}
	}
	pkt := make([]byte, 4+32)
	pkt[0], pkt[3] = 32, seq+1
	binary.LittleEndian.PutUint32(pkt[4:], mysqlLongPassword|mysqlProtocol41|mysqlSSL|mysqlSecureConn)
	binary.LittleEndian.PutUint32(pkt[8:], 1<<24)
	pkt[12] = charset
	_, err = conn.Write(pkt)
	return err
}

func readMySQLPacket(rd io.Reader) (seq byte, payload []byte, err error) {
	var hdr [4]byte
	if _, err := io.ReadFull(rd, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
	if n == 0 || n > 4096 {
		return 0, nil, fmt.Errorf("MySQL packet of %d bytes", n)
	}
	payload = make([]byte, n)
	if _, err := io.ReadFull(rd, payload); err != nil {
		return 0, nil, err
	}
	return hdr[3], payload, nil
}

// mysqlServerCaps reads the capability flags and character set from a
// protocol 10 handshake. An error packet (0xff) is returned as an error.
func mysqlServerCaps(p []byte) (caps uint32, charset byte, err error) {
	if len(p) > 0 && p[0] == 0xff {
		msg := ""
		if len(p) > 3 {
			msg = string(p[3:])
		}
		return 0, 0, fmt.Errorf("the MySQL server refused the connection: %s", clip(msg, 120))
	}
	if len(p) < 1 || p[0] != 10 {
		return 0, 0, errors.New("not a MySQL protocol 10 handshake")
	}
	i := 1
	end := -1
	for j := i; j < len(p); j++ {
		if p[j] == 0 {
			end = j
			break
		}
	}
	if end < 0 {
		return 0, 0, errors.New("MySQL handshake has no server version")
	}
	i = end + 1 + 4 + 8 + 1 // version NUL, connection id, auth data 1, filler
	if len(p) < i+2 {
		return 0, 0, errors.New("short MySQL handshake")
	}
	caps = uint32(binary.LittleEndian.Uint16(p[i:]))
	i += 2
	charset = 0x21
	if len(p) >= i+5 {
		charset = p[i]
		caps |= uint32(binary.LittleEndian.Uint16(p[i+3:])) << 16
	}
	return caps, charset, nil
}

// handshake opens a connection, upgrades it if needed, and runs a TLS
// handshake with cfg.
func handshake(ctx context.Context, t Target, timeout time.Duration, cfg *tls.Config) (tls.ConnectionState, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := openConn(cctx, t, timeout)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	tc := tls.Client(conn, cfg)
	if err := tc.HandshakeContext(cctx); err != nil {
		return tls.ConnectionState{}, &tlsHandshakeError{err}
	}
	return tc.ConnectionState(), nil
}
