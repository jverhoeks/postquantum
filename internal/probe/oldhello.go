package probe

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"net"
	"time"
)

// Go's TLS client sends the supported_versions extension even when it is
// capped at TLS 1.2 or lower. A real TLS 1.0 to 1.2 client never does, and
// some servers (Google's among them) refuse static RSA key exchange to a
// client that sends it while still serving old clients. The legacy tries
// therefore strip that extension from the ClientHello, so they look like
// the clients they stand for.
//
// Go hashes the hello it built, not the one sent, so the handshake then
// fails at Finished. The evidence is the ServerHello: the server answered
// with that protocol version and one of the offered suites.

const extSupportedVersions = 43

// oldHelloConn strips supported_versions from the first write and reads the
// version and cipher suite from the server's ServerHello.
type oldHelloConn struct {
	net.Conn
	wrote   bool
	in      []byte
	done    bool
	version uint16
	suite   uint16
}

func (c *oldHelloConn) Write(p []byte) (int, error) {
	if c.wrote {
		return c.Conn.Write(p)
	}
	c.wrote = true
	if _, err := c.Conn.Write(stripExtension(p, extSupportedVersions)); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *oldHelloConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if !c.done && n > 0 {
		c.in = append(c.in, p[:n]...)
		c.version, c.suite, c.done = parseServerHello(c.in)
		if len(c.in) > 1<<14 {
			c.done = true
		}
	}
	return n, err
}

// legacyHandshake runs one legacy try and returns the version and suite the
// server chose. ok is false when no ServerHello came back.
func legacyHandshake(ctx context.Context, t Target, timeout time.Duration, cfg *tls.Config) (version, suite uint16, ok bool, err error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := openConn(cctx, t, timeout)
	if err != nil {
		return 0, 0, false, err
	}
	defer conn.Close()
	oc := &oldHelloConn{Conn: conn}
	herr := tls.Client(oc, cfg).HandshakeContext(cctx)
	if oc.version != 0 {
		return oc.version, oc.suite, true, nil
	}
	return 0, 0, false, herr
}

// parseServerHello reads the version and cipher suite of a ServerHello at
// the start of b. done is true once it is known whether b starts with one.
func parseServerHello(b []byte) (version, suite uint16, done bool) {
	if len(b) < 5 {
		return 0, 0, false
	}
	if b[0] != 0x16 {
		return 0, 0, true // an alert or something else
	}
	rec := b[5:]
	if len(rec) < 4 {
		return 0, 0, false
	}
	if rec[0] != 2 {
		return 0, 0, true
	}
	// version(2) random(32) session id length(1)
	if len(rec) < 4+2+32+1 {
		return 0, 0, false
	}
	p := 4 + 2 + 32
	sid := int(rec[p])
	p += 1 + sid
	if sid > 32 {
		return 0, 0, true
	}
	if len(rec) < p+2 {
		return 0, 0, false
	}
	return binary.BigEndian.Uint16(rec[4:]), binary.BigEndian.Uint16(rec[p:]), true
}

// stripExtension removes extension typ from a ClientHello record. Anything
// it cannot parse is returned unchanged.
func stripExtension(rec []byte, typ uint16) []byte {
	if len(rec) < 9 || rec[0] != 0x16 || rec[5] != 1 {
		return rec
	}
	recLen := int(binary.BigEndian.Uint16(rec[3:]))
	hsLen := int(rec[6])<<16 | int(rec[7])<<8 | int(rec[8])
	if recLen != len(rec)-5 || hsLen != recLen-4 {
		return rec
	}
	b := rec[9:]
	p := 2 + 32                            // version, random
	for _, width := range []int{1, 2, 1} { // session id, cipher suites, compression
		if len(b) < p+width {
			return rec
		}
		n := int(b[p])
		if width == 2 {
			n = int(binary.BigEndian.Uint16(b[p:]))
		}
		p += width + n
	}
	if len(b) < p+2 {
		return rec
	}
	extLen := int(binary.BigEndian.Uint16(b[p:]))
	if len(b) != p+2+extLen {
		return rec
	}
	exts := b[p+2:]
	out := make([]byte, 0, len(exts))
	for len(exts) > 0 {
		if len(exts) < 4 {
			return rec
		}
		n := int(binary.BigEndian.Uint16(exts[2:]))
		if len(exts) < 4+n {
			return rec
		}
		if binary.BigEndian.Uint16(exts) != typ {
			out = append(out, exts[:4+n]...)
		}
		exts = exts[4+n:]
	}
	body := append(append([]byte{}, b[:p]...), byte(len(out)>>8), byte(len(out)))
	body = append(body, out...)
	res := []byte{rec[0], rec[1], rec[2], byte((len(body) + 4) >> 8), byte(len(body) + 4), 1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(res, body...)
}
