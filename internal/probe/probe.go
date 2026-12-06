// Package probe talks to a remote SSH, TLS, STARTTLS, Redis, or SQL Server port
// and scores the cryptography it negotiates and still accepts.
package probe

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/jverhoeks/postquantum/internal/certinfo"
	"github.com/jverhoeks/postquantum/internal/model"
	"github.com/jverhoeks/postquantum/internal/score"
)

// Options controls one probe.
type Options struct {
	Timeout time.Duration
	OpenSSL string
	Bundle  string
	SNI     string
	Private bool
	Legacy  bool
	Groups  bool // ask for each post-quantum group alone (TLS 1.3 only)
}

// One probes a single target.
func One(ctx context.Context, raw string, opt Options) (model.Handshake, error) {
	if opt.Timeout <= 0 {
		opt.Timeout = 10 * time.Second
	}
	t, err := Parse(raw, opt.SNI)
	if err != nil {
		return model.Handshake{Target: raw}, err
	}
	var h model.Handshake
	switch t.Mode {
	case "ssh":
		h, err = probeSSH(ctx, t, opt.Timeout)
	case "tds":
		h, err = probeMSSQL(ctx, t, opt)
	case "redis":
		h, err = probeRedis(ctx, t, opt)
	case "starttls":
		h, err = probeOpenSSL(ctx, t, opt, true)
	default:
		h, err = dialTLS(ctx, t, opt.Timeout, opt.Bundle)
		if err == nil && opt.Legacy {
			h.Legacy = legacy(ctx, t, opt, h.Protocol)
			h.AcceptsOld, h.AcceptsTLS12 = acceptedLegacy(h.Legacy)
		}
		if err == nil && opt.Groups && strings.Contains(h.Protocol, "1.3") {
			h.GroupTries = groupTries(ctx, t, opt)
			h.PQGroups = acceptedGroups(h.GroupTries)
		}
	}
	if err != nil && h.Target == "" {
		h.Target = t.Display
		h.Host = t.Host
		h.Port = t.Port
		h.Mode = t.Mode
	}
	if err == nil && h.Protocol != "plaintext" {
		finishScore(&h, opt.Private)
	}
	return h, err
}

func finishScore(h *model.Handshake, private bool) {
	var leaf *model.CertRecord
	if len(h.Certs) > 0 {
		c := h.Certs[0]
		leaf = &c
	}
	pub := h.PublicWeb && !private
	h.Score = score.SessionScore(score.Session{
		Name:         h.Target,
		Kind:         h.Mode,
		Where:        fmt.Sprintf("%s:%d", h.Host, h.Port),
		Protocol:     h.Protocol,
		Kex:          h.Group,
		Cipher:       h.Cipher,
		Leaf:         leaf,
		Chain:        h.Certs,
		PublicWeb:    pub,
		AcceptsOld:   h.AcceptsOld,
		AcceptsTLS12: h.AcceptsTLS12,
		PQGroups:     h.PQGroups,
		HostKey:      h.HostKey,
	})
	for i := range h.Certs {
		covered := time.Time{}
		if leaf != nil {
			covered = leaf.NotAfter
		}
		h.Certs[i].Score = score.CertScore(h.Certs[i], pub && h.Certs[i].IsCA, covered, time.Now())
	}
}

func probeOpenSSL(ctx context.Context, t Target, opt Options, withLegacy bool) (model.Handshake, error) {
	if t.StartTLS == "smtp" {
		offers, err := smtpPreflight(ctx, t.Host, t.Port, opt.Timeout)
		if err != nil {
			h := baseHandshake(t)
			h.Mode = t.Mode
			return h, err
		}
		if !offers {
			return plaintext(t, "The SMTP server answered EHLO without STARTTLS. Mail on this port stays plaintext."), nil
		}
	}
	bin := Bin(opt.OpenSSL)
	args := connectArgs(t)
	if opt.Bundle != "" {
		args = append(args, "-CAfile", opt.Bundle)
	}
	stdout, stderr, err := runOpenSSL(ctx, bin, args, opt.Timeout)
	if opensslMissing(err) {
		return baseHandshake(t), fmt.Errorf("openssl is not installed (%s)", bin)
	}
	res := ParseOpenSSL(stdout, stderr)
	h := baseHandshake(t)
	h.Mode = t.Mode
	if !res.Accepted && t.StartTLS != "" && STARTTLSRefused(stdout, stderr) {
		low := strings.ToLower(stdout + stderr)
		if strings.Contains(low, "mysql server does not support ssl") {
			return plaintext(t, "The MySQL server does not support TLS. Traffic on this port stays plaintext."), nil
		}
		if t.StartTLS == "smtp" {
			// EHLO advertised STARTTLS, but the command failed.
			return h, fmt.Errorf("the SMTP server advertised STARTTLS but the upgrade failed: %s", clip(stderr, 200))
		}
		// openssl prints the same text when the server lacks STARTTLS and
		// when it rejected the session, so this is not proof of plaintext.
		return h, fmt.Errorf("STARTTLS did not happen. The %s server either does not offer it or rejected the session. Check by hand: openssl s_client -starttls %s -connect %s",
			strings.ToUpper(t.StartTLS), t.StartTLS, net.JoinHostPort(t.Host, strconv.Itoa(t.Port)))
	}
	h.Protocol = res.Protocol
	h.Cipher = res.Cipher
	h.Group = res.Group
	if res.PEM != "" {
		certs, perr := certinfo.ParsePEM([]byte(res.PEM))
		if perr == nil && len(certs) > 0 {
			// Verify in Go, like the direct TLS path, so the hostname is
			// really checked and a --bundle anchor is not counted as public.
			settleChain(ctx, &h, certs, t, opt.Bundle)
		}
	}
	if len(h.Certs) == 0 {
		h.VerifyOK = false
		h.VerifyError = firstNonEmpty(res.VerifyError, "no certificate")
	}
	if !res.Accepted {
		msg := clip(stderr, 300)
		if msg == "" {
			msg = clip(stdout, 300)
		}
		if err != nil && msg == "" {
			msg = err.Error()
		}
		return h, fmt.Errorf("handshake failed: %s", msg)
	}
	if withLegacy && opt.Legacy {
		h.Legacy = legacy(ctx, t, opt, h.Protocol)
		h.AcceptsOld, h.AcceptsTLS12 = acceptedLegacy(h.Legacy)
	}
	if withLegacy && opt.Groups && strings.Contains(h.Protocol, "1.3") {
		h.GroupTries = groupTries(ctx, t, opt)
		h.PQGroups = acceptedGroups(h.GroupTries)
	}
	return h, nil
}

func plaintext(t Target, detail string) model.Handshake {
	h := baseHandshake(t)
	h.Mode = t.Mode
	h.Protocol = "plaintext"
	h.Score = score.PlainScore(t.Display, t.StartTLS, net.JoinHostPort(t.Host, strconv.Itoa(t.Port)), detail)
	return h
}

// Names of the legacy tries that need more than the name to report.
const (
	tryCBC    = "AES128-SHA"
	tryRSAKex = "RSA key exchange"
	tryTLS12  = "TLSv1.2"
)

// legacy asks for old protocols and ciphers one at a time. negotiated is
// the protocol of the normal handshake; TLS 1.2 is tried only after 1.3.
func legacy(ctx context.Context, t Target, opt Options, negotiated string) []model.LegacyTry {
	bin := Bin(opt.OpenSSL)
	tries := []struct {
		name, flag, cipher string
	}{
		{"TLSv1.0", "-tls1", "DEFAULT:@SECLEVEL=0"},
		{"TLSv1.1", "-tls1_1", "DEFAULT:@SECLEVEL=0"},
		{tryCBC, "-tls1_2", "AES128-SHA:AES256-SHA:DES-CBC3-SHA:@SECLEVEL=0"},
		// Static RSA key exchange with AEAD ciphers: no forward secrecy.
		{tryRSAKex, "-tls1_2", "AES256-GCM-SHA384:AES128-GCM-SHA256:AES256-SHA256:AES128-SHA256:@SECLEVEL=0"},
	}
	if strings.Contains(negotiated, "1.3") {
		tries = append(tries, struct{ name, flag, cipher string }{tryTLS12, "-tls1_2", ""})
	}
	var out []model.LegacyTry
	each := opt.Timeout
	if each > 8*time.Second {
		each = 8 * time.Second
	}
	for _, tr := range tries {
		args := connectArgs(t, tr.flag)
		if tr.cipher != "" {
			args = connectArgs(t, tr.flag, "-cipher", tr.cipher)
		}
		stdout, stderr, runErr := runOpenSSL(ctx, bin, args, each)
		if opensslMissing(runErr) {
			out = append(out, model.LegacyTry{Name: tr.name, Error: "openssl is not installed"})
			break
		}
		// LibreSSL has no security levels and rejects the whole cipher
		// string, which would make every legacy try look refused.
		if strings.Contains(stderr, "error setting cipher list") && strings.Contains(tr.cipher, ":@SECLEVEL=0") {
			args = connectArgs(t, tr.flag, "-cipher", strings.TrimSuffix(tr.cipher, ":@SECLEVEL=0"))
			stdout, stderr, _ = runOpenSSL(ctx, bin, args, each)
		}
		res := ParseOpenSSL(stdout, stderr)
		ok := res.Accepted && versionMatches(tr.flag, res.Protocol)
		item := model.LegacyTry{Name: tr.name, Accepted: ok, Protocol: res.Protocol, Cipher: res.Cipher}
		if !ok {
			item.Error = clip(firstNonEmpty(stderr, stdout), 180)
		}
		out = append(out, item)
	}
	return out
}

func versionMatches(flag, protocol string) bool {
	p := strings.ToLower(strings.ReplaceAll(protocol, " ", ""))
	switch flag {
	case "-tls1":
		return p == "tlsv1" || p == "tlsv1.0" || strings.Contains(p, "tlsv1/ssl")
	case "-tls1_1":
		return strings.Contains(p, "1.1")
	case "-tls1_2":
		return strings.Contains(p, "1.2")
	default:
		return true
	}
}

// acceptedLegacy lists the old cryptography a server accepted, and says
// whether it also accepted TLS 1.2 (modern, but with no ML-KEM).
func acceptedLegacy(tries []model.LegacyTry) (old []string, tls12 bool) {
	for _, tr := range tries {
		if !tr.Accepted {
			continue
		}
		switch tr.Name {
		case tryTLS12:
			tls12 = true
		case tryCBC, tryRSAKex:
			// Both cipher lists hold only static RSA key exchange suites.
			old = append(old, first(tr.Cipher, tr.Name)+" (RSA key exchange)")
		default:
			old = append(old, tr.Name)
		}
	}
	return old, tls12
}

func probeRedis(ctx context.Context, t Target, opt Options) (model.Handshake, error) {
	h, err := dialTLS(ctx, t, opt.Timeout, opt.Bundle)
	if err == nil {
		if opt.Legacy {
			h.Legacy = legacy(ctx, t, opt, h.Protocol)
			h.AcceptsOld, h.AcceptsTLS12 = acceptedLegacy(h.Legacy)
		}
		return h, nil
	}
	plain, perr := redisPlain(ctx, t, opt.Timeout)
	h = baseHandshake(t)
	h.Mode = "redis"
	if plain {
		h.Protocol = "plaintext"
		h.Score = score.PlainScore(t.Display, "redis", fmt.Sprintf("%s:%d", t.Host, t.Port), "Redis answered PING without TLS.")
		return h, nil
	}
	if perr != nil {
		return h, fmt.Errorf("tls: %v", err)
	}
	return h, err
}

func redisPlain(ctx context.Context, t Target, timeout time.Duration) (bool, error) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(t.Host, strconv.Itoa(t.Port)))
	if err != nil {
		return false, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte("PING\r\n")); err != nil {
		return false, err
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if n == 0 {
		return false, err
	}
	s := string(buf[:n])
	if strings.HasPrefix(s, "+PONG") || strings.HasPrefix(s, "-") || strings.HasPrefix(s, "$") {
		return true, nil
	}
	return false, nil
}

func probeMSSQL(ctx context.Context, t Target, opt Options) (model.Handshake, error) {
	d := net.Dialer{Timeout: opt.Timeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(t.Host, strconv.Itoa(t.Port)))
	if err != nil {
		return baseHandshake(t), err
	}
	defer conn.Close()
	cfg := tlsConfig(t, opt.Bundle)
	enc, cs, plain, err := probeTDS(conn, cfg, opt.Timeout)
	h := baseHandshake(t)
	h.Mode = "tds"
	if plain {
		h.Protocol = "plaintext"
		h.Score = score.PlainScore(t.Display, "tds", fmt.Sprintf("%s:%d", t.Host, t.Port), fmt.Sprintf("SQL Server prelogin encryption byte is %d (off or not supported).", enc))
		return h, nil
	}
	if err != nil {
		return h, err
	}
	got, err := handshakeFromState(ctx, t, cs, opt.Bundle)
	if err != nil {
		return h, err
	}
	got.Mode = "tds"
	return got, nil
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
