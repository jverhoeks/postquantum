package probe

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jverhoeks/postquantum/internal/model"
	"github.com/jverhoeks/postquantum/internal/score"
)

// The client side of the probe: what a current OpenSSH client offers, in
// its order of preference. The negotiated algorithm is the first entry here
// that the server also offers (RFC 4253 section 7.1), so the result is what
// that client would get, whatever ssh is installed locally.
var (
	sshClientKex = []string{
		"mlkem768x25519-sha256",
		"sntrup761x25519-sha512",
		"sntrup761x25519-sha512@openssh.com",
		"curve25519-sha256",
		"curve25519-sha256@libssh.org",
		"ecdh-sha2-nistp256",
		"ecdh-sha2-nistp384",
		"ecdh-sha2-nistp521",
		"diffie-hellman-group-exchange-sha256",
		"diffie-hellman-group16-sha512",
		"diffie-hellman-group18-sha512",
		"diffie-hellman-group14-sha256",
	}
	sshClientHostKey = []string{
		"ssh-ed25519",
		"ecdsa-sha2-nistp256",
		"ecdsa-sha2-nistp384",
		"ecdsa-sha2-nistp521",
		"sk-ssh-ed25519@openssh.com",
		"sk-ecdsa-sha2-nistp256@openssh.com",
		"rsa-sha2-512",
		"rsa-sha2-256",
	}
	sshClientCipher = []string{
		"chacha20-poly1305@openssh.com",
		"aes128-gcm@openssh.com",
		"aes256-gcm@openssh.com",
		"aes128-ctr",
		"aes192-ctr",
		"aes256-ctr",
	}
)

// KEXINIT is the server's algorithm proposal (RFC 4253 section 7.1).
type KEXINIT struct {
	Kex, HostKey, CiphersCtoS, CiphersStoC []string
}

// probeSSH reads the server's banner and its KEXINIT, which every SSH
// server sends before any authentication, then closes the connection.
// Nothing is signed or authenticated.
func probeSSH(ctx context.Context, t Target, timeout time.Duration) (model.Handshake, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	h := model.Handshake{
		Target:      t.Display,
		Host:        t.Host,
		Port:        t.Port,
		Mode:        "ssh",
		Protocol:    "SSH",
		ClientAlgos: sshClientKex,
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(t.Host, strconv.Itoa(t.Port)))
	if err != nil {
		return h, fmt.Errorf("ssh probe failed: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := io.WriteString(conn, "SSH-2.0-pqcheck\r\n"); err != nil {
		return h, fmt.Errorf("ssh probe failed: %w", err)
	}
	rd := bufio.NewReaderSize(conn, 4096)
	software, err := readSSHBanner(rd)
	if err != nil {
		return h, fmt.Errorf("ssh probe failed: %w", err)
	}
	h.RemoteSoftware = software
	payload, err := readSSHPacket(rd)
	if err != nil {
		return h, fmt.Errorf("ssh probe failed: %w", err)
	}
	k, err := ParseKEXINIT(payload)
	if err != nil {
		return h, fmt.Errorf("ssh probe failed: %w", err)
	}
	h.ServerAlgos = unique(slices.Concat(k.Kex, k.HostKey, k.CiphersCtoS, k.CiphersStoC))
	h.Group = pick(sshClientKex, k.Kex)
	h.HostKey = pick(sshClientHostKey, k.HostKey)
	h.Cipher = pick(sshClientCipher, k.CiphersStoC)
	if h.Group == "" || h.HostKey == "" || h.Cipher == "" {
		return h, fmt.Errorf("ssh probe failed: a current OpenSSH client and this server share no %s", missing(h))
	}
	old := score.OldSSHAlgos(h.ServerAlgos)
	h.AcceptsOld = unique(append(old, score.OldSSHAlgos([]string{h.HostKey})...))
	return h, nil
}

func missing(h model.Handshake) string {
	switch {
	case h.Group == "":
		return "key exchange"
	case h.HostKey == "":
		return "host key algorithm"
	}
	return "cipher"
}

// pick is the first client algorithm the server also offers.
func pick(client, server []string) string {
	for _, c := range client {
		if slices.Contains(server, c) {
			return c
		}
	}
	return ""
}

// readSSHBanner reads lines until "SSH-". A server may send other lines
// first (RFC 4253 section 4.2); those are capped at 32 lines of 255 bytes.
// It returns the software part of the version string.
func readSSHBanner(rd *bufio.Reader) (string, error) {
	for i := 0; i < 32; i++ {
		raw, err := rd.ReadSlice('\n')
		if err == bufio.ErrBufferFull || len(raw) > 255 {
			return "", errors.New("banner line longer than 255 bytes")
		}
		if err != nil {
			return "", fmt.Errorf("no SSH banner: %w", err)
		}
		line := strings.TrimRight(string(raw), "\r\n")
		if !strings.HasPrefix(line, "SSH-") {
			continue
		}
		proto, rest, ok := strings.Cut(line[4:], "-")
		if !ok {
			return "", fmt.Errorf("malformed SSH banner %q", clip(line, 60))
		}
		if proto != "2.0" && proto != "1.99" {
			return "", fmt.Errorf("the server speaks SSH protocol %s only", clip(proto, 10))
		}
		software, _, _ := strings.Cut(rest, " ")
		return software, nil
	}
	return "", errors.New("no SSH banner in the first 32 lines")
}

// maxSSHPacket is the packet size every implementation must accept
// (RFC 4253 section 6.1). A KEXINIT is far smaller.
const maxSSHPacket = 35000

// readSSHPacket reads one unencrypted binary packet and returns its
// payload.
func readSSHPacket(rd io.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(rd, hdr[:]); err != nil {
		return nil, fmt.Errorf("no KEXINIT: %w", err)
	}
	n := binary.BigEndian.Uint32(hdr[:4])
	pad := int(hdr[4])
	if n < 5 || n > maxSSHPacket {
		return nil, fmt.Errorf("SSH packet length %d", n)
	}
	if pad >= int(n) {
		return nil, fmt.Errorf("SSH padding %d in a packet of %d", pad, n)
	}
	body := make([]byte, n-1)
	if _, err := io.ReadFull(rd, body); err != nil {
		return nil, fmt.Errorf("short SSH packet: %w", err)
	}
	return body[:len(body)-pad], nil
}

// ParseKEXINIT reads an SSH_MSG_KEXINIT payload: message number 20, a
// 16-byte cookie, then ten name-lists. Only the first four are kept.
func ParseKEXINIT(p []byte) (KEXINIT, error) {
	var k KEXINIT
	if len(p) < 17 || p[0] != 20 {
		return k, errors.New("the first packet is not a KEXINIT")
	}
	p = p[17:]
	lists := make([][]string, 0, 10)
	for i := 0; i < 10; i++ {
		if len(p) < 4 {
			return k, errors.New("KEXINIT is cut short")
		}
		n := binary.BigEndian.Uint32(p)
		p = p[4:]
		if uint64(n) > uint64(len(p)) {
			return k, errors.New("KEXINIT name-list runs past the packet")
		}
		lists = append(lists, nameList(string(p[:n])))
		p = p[n:]
	}
	k.Kex = slices.DeleteFunc(lists[0], func(s string) bool {
		// Markers for protocol extensions, not key exchanges.
		return s == "ext-info-s" || s == "ext-info-c" || strings.HasPrefix(s, "kex-strict-")
	})
	k.HostKey, k.CiphersCtoS, k.CiphersStoC = lists[1], lists[2], lists[3]
	return k, nil
}

func nameList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func unique(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
