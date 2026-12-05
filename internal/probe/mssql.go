package probe

import (
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
)

// prelogin builds a TDS prelogin that asks for encryption.
// The encryption byte is ENCRYPT_ON (1).
func prelogin() []byte { return preloginEnc(0x01) }

func preloginEnc(enc byte) []byte {
	opts := []struct {
		token byte
		data  []byte
	}{
		{0x00, []byte{0x0f, 0x00, 0x00, 0x00, 0x00, 0x00}},
		{0x01, []byte{enc}},
		{0x02, []byte{0x00}},
		{0x03, []byte{0, 0, 0, 0}},
		{0x04, []byte{0x00}},
	}
	tableLen := len(opts)*5 + 1
	payload := make([]byte, tableLen)
	var data []byte
	for i, o := range opts {
		off := tableLen + len(data)
		base := i * 5
		payload[base] = o.token
		binary.BigEndian.PutUint16(payload[base+1:], uint16(off))
		binary.BigEndian.PutUint16(payload[base+3:], uint16(len(o.data)))
		data = append(data, o.data...)
	}
	payload[len(opts)*5] = 0xff
	payload = append(payload, data...)
	return tdsHeader(0x12, payload)
}

func tdsHeader(kind byte, payload []byte) []byte {
	n := 8 + len(payload)
	h := []byte{kind, 0x01, byte(n >> 8), byte(n), 0, 0, 1, 0}
	return append(h, payload...)
}

// encryptionByte reads the ENCRYPTION option from a prelogin response.
// Values: 0 off, 1 on, 2 not supported, 3 required.
func encryptionByte(packet []byte) (byte, bool) {
	if len(packet) < 8 || packet[0] != 0x04 && packet[0] != 0x12 {
		return 0, false
	}
	payload := packet[8:]
	for i := 0; i+5 <= len(payload); {
		token := payload[i]
		if token == 0xff {
			break
		}
		off := int(binary.BigEndian.Uint16(payload[i+1:]))
		ln := int(binary.BigEndian.Uint16(payload[i+3:]))
		if token == 0x01 && ln >= 1 && off >= 0 && off+ln <= len(payload) {
			return payload[off], true
		}
		i += 5
	}
	return 0, false
}

func readTDS(conn net.Conn) ([]byte, error) {
	hdr := make([]byte, 8)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return nil, err
	}
	n := int(hdr[2])<<8 | int(hdr[3])
	if n < 8 || n > 1<<20 {
		return nil, fmt.Errorf("bad tds length %d", n)
	}
	rest := make([]byte, n-8)
	if _, err := io.ReadFull(conn, rest); err != nil {
		return nil, err
	}
	return append(hdr, rest...), nil
}

func probeTDS(conn net.Conn, cfg *tls.Config, timeout time.Duration) (enc byte, state tls.ConnectionState, plain bool, err error) {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err = conn.Write(prelogin()); err != nil {
		return 0, tls.ConnectionState{}, false, err
	}
	pkt, err := readTDS(conn)
	if err != nil {
		return 0, tls.ConnectionState{}, false, err
	}
	enc, ok := encryptionByte(pkt)
	if !ok {
		return 0, tls.ConnectionState{}, false, fmt.Errorf("tds prelogin had no encryption option")
	}
	if enc == 0 || enc == 2 {
		return enc, tls.ConnectionState{}, true, nil
	}
	tlsConn := tls.Client(conn, cfg)
	if err := tlsConn.Handshake(); err != nil {
		return enc, tls.ConnectionState{}, false, err
	}
	return enc, tlsConn.ConnectionState(), false, nil
}
