// Package probe talks to a remote SSH, TLS, STARTTLS, Redis, or SQL Server port
// and scores the cryptography it negotiates and still accepts.
package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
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

	// viaOpenSSL sends the legacy and group tries to openssl as well. It
	// is set when Go could not finish the normal handshake, since Go would
	// then refuse every try for the same reason.
	viaOpenSSL bool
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
	default:
		h, err = probeTLS(ctx, t, opt)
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
		Name:          h.Target,
		Kind:          h.Mode,
		Where:         fmt.Sprintf("%s:%d", h.Host, h.Port),
		Protocol:      h.Protocol,
		Kex:           h.Group,
		Cipher:        h.Cipher,
		Leaf:          leaf,
		Chain:         h.Certs,
		PublicWeb:     pub,
		AcceptsOld:    h.AcceptsOld,
		AcceptsTLS12:  h.AcceptsTLS12,
		PQGroups:      h.PQGroups,
		HostKey:       h.HostKey,
		LegacyChecked: len(h.Legacy) > 0,
	})
	for i := range h.Certs {
		covered := time.Time{}
		if leaf != nil {
			covered = leaf.NotAfter
		}
		h.Certs[i].Score = score.CertScore(h.Certs[i], pub && h.Certs[i].IsCA, covered, time.Now())
	}
}

// probeTLS does the handshake, the legacy tries, and the group tries with
// Go's crypto/tls. When the TCP connection and any STARTTLS upgrade work
// but Go cannot finish the handshake (only pure ML-KEM-768, or only
// ciphers Go lacks such as DHE), openssl takes over if it is installed.
// The main handshake allows TLS 1.0 so a server stuck on an old version
// is still graded instead of failing.
func probeTLS(ctx context.Context, t Target, opt Options) (model.Handshake, error) {
	cfg := tlsConfig(t, opt.Bundle)
	cfg.MinVersion = tls.VersionTLS10
	cs, err := handshake(ctx, t, opt.Timeout, cfg)
	if err != nil {
		var pe *plainError
		if errors.As(err, &pe) {
			return plaintext(t, pe.detail), nil
		}
		var re *refusedError
		if errors.As(err, &re) {
			return baseHandshake(t), fmt.Errorf("STARTTLS did not happen: %s. The server either does not offer it or rejected the session", re.detail)
		}
		var he *tlsHandshakeError
		var ne net.Error
		// A timeout would only time out again in openssl.
		if errors.As(err, &he) && !(errors.As(err, &ne) && ne.Timeout()) {
			if bin, ok := opensslPath(opt.OpenSSL); ok {
				opt.OpenSSL, opt.viaOpenSSL = bin, true
				h, oerr := probeOpenSSL(ctx, t, opt)
				h.Engine = "openssl"
				if oerr != nil {
					return h, fmt.Errorf("go: %v; openssl: %v", err, oerr)
				}
				return h, nil
			}
			return baseHandshake(t), fmt.Errorf("%v. Go's TLS client could not finish the handshake; install openssl so pqcheck can try it", err)
		}
		return baseHandshake(t), err
	}
	h, err := handshakeFromState(ctx, t, cs, opt.Bundle)
	if err != nil {
		return h, err
	}
	if opt.Legacy {
		h.Legacy = legacy(ctx, t, opt, h.Protocol)
		h.AcceptsOld, h.AcceptsTLS12 = acceptedLegacy(h.Legacy)
	}
	if opt.Groups && strings.Contains(h.Protocol, "1.3") {
		h.GroupTries = groupTries(ctx, t, opt)
		h.PQGroups = acceptedGroups(h.GroupTries)
	}
	return h, nil
}

// probeOpenSSL runs openssl s_client. It is reached only after the Go
// handshake failed, so a STARTTLS server is known to offer the upgrade.
func probeOpenSSL(ctx context.Context, t Target, opt Options) (model.Handshake, error) {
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
	if !res.Accepted && !STARTTLSRefused(stdout, stderr) {
		// openssl's default groups leave out pure ML-KEM, which is the
		// one group Go lacks. Older openssl rejects the list and the
		// first answer stands.
		o2, e2, err2 := runOpenSSL(ctx, bin, append(args, "-groups", fallbackGroups), opt.Timeout)
		if r2 := ParseOpenSSL(o2, e2); r2.Accepted {
			stdout, stderr, err, res = o2, e2, err2, r2
		}
	}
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
	if opt.Legacy {
		h.Legacy = legacy(ctx, t, opt, h.Protocol)
		h.AcceptsOld, h.AcceptsTLS12 = acceptedLegacy(h.Legacy)
	}
	if opt.Groups && strings.Contains(h.Protocol, "1.3") {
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

// fallbackGroups is what openssl offers when its defaults failed: pure
// ML-KEM first, then the usual hybrid and classical groups.
const fallbackGroups = "MLKEM768:MLKEM1024:X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:X25519:P-256:P-384:P-521"

// Names of the legacy tries that need more than the name to report.
const (
	tryCBC    = "AES128-SHA"
	tryRSAKex = "RSA key exchange"
	tryTLS12  = "TLSv1.2"
)

// legacy asks for old protocols and ciphers one at a time with Go's TLS
// client. negotiated is the protocol of the normal handshake; TLS 1.2 is
// tried only after 1.3. Go has no DHE cipher suites, so a TLS 1.0 or 1.1
// refusal is asked again with openssl when it is installed.
func legacy(ctx context.Context, t Target, opt Options, negotiated string) []model.LegacyTry {
	type try struct {
		name    string
		version uint16
		suites  []uint16
		// flag and cipher are the openssl s_client arguments for the
		// same try.
		flag, cipher string
		// recheck asks openssl again after a Go refusal, for the DHE
		// suites Go does not have.
		recheck bool
	}
	tries := []try{
		{"TLSv1.0", tls.VersionTLS10, allSuites(tls.VersionTLS10), "-tls1", "DEFAULT:@SECLEVEL=0", true},
		{"TLSv1.1", tls.VersionTLS11, allSuites(tls.VersionTLS11), "-tls1_1", "DEFAULT:@SECLEVEL=0", true},
		{tryCBC, tls.VersionTLS12, []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_AES_256_CBC_SHA, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA},
			"-tls1_2", "AES128-SHA:AES256-SHA:DES-CBC3-SHA:@SECLEVEL=0", false},
		// Static RSA key exchange with AEAD ciphers: no forward secrecy.
		{tryRSAKex, tls.VersionTLS12, []uint16{tls.TLS_RSA_WITH_AES_256_GCM_SHA384, tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_128_CBC_SHA256},
			"-tls1_2", "AES256-GCM-SHA384:AES128-GCM-SHA256:AES256-SHA256:AES128-SHA256:@SECLEVEL=0", false},
	}
	if strings.Contains(negotiated, "1.3") {
		tries = append(tries, try{tryTLS12, tls.VersionTLS12, allSuites(tls.VersionTLS12), "-tls1_2", "", false})
	}
	each := min(opt.Timeout, 8*time.Second)
	bin, haveSSL := opensslPath(opt.OpenSSL)
	var out []model.LegacyTry
	for _, tr := range tries {
		if opt.viaOpenSSL {
			out = append(out, opensslLegacy(ctx, t, bin, tr.name, tr.flag, tr.cipher, each))
			continue
		}
		cfg := tlsConfig(t, "")
		cfg.MinVersion, cfg.MaxVersion, cfg.CipherSuites = tr.version, tr.version, tr.suites
		version, suite, ok, err := legacyHandshake(ctx, t, each, cfg)
		item := model.LegacyTry{Name: tr.name}
		switch {
		case ok && version == tr.version && slices.Contains(tr.suites, suite):
			item.Accepted, item.Protocol, item.Cipher = true, protocolName(version), opensslCipher(suite)
		case tr.recheck && haveSSL:
			item = opensslLegacy(ctx, t, bin, tr.name, tr.flag, tr.cipher, each)
		default:
			item.Error = clip(fmt.Sprint(firstErr(err, "the server picked another version or cipher")), 180)
			if tr.recheck {
				item.Error += " (Go has no DHE ciphers; install openssl to try those too)"
			}
		}
		out = append(out, item)
	}
	return out
}

// opensslLegacy is one legacy try with openssl s_client.
func opensslLegacy(ctx context.Context, t Target, bin, name, flag, cipher string, each time.Duration) model.LegacyTry {
	args := connectArgs(t, flag)
	if cipher != "" {
		args = connectArgs(t, flag, "-cipher", cipher)
	}
	stdout, stderr, runErr := runOpenSSL(ctx, bin, args, each)
	if opensslMissing(runErr) {
		return model.LegacyTry{Name: name, Error: "openssl is not installed"}
	}
	// LibreSSL has no security levels and rejects the whole cipher
	// string, which would make every legacy try look refused.
	if strings.Contains(stderr, "error setting cipher list") && strings.Contains(cipher, ":@SECLEVEL=0") {
		args = connectArgs(t, flag, "-cipher", strings.TrimSuffix(cipher, ":@SECLEVEL=0"))
		stdout, stderr, _ = runOpenSSL(ctx, bin, args, each)
	}
	res := ParseOpenSSL(stdout, stderr)
	ok := res.Accepted && versionMatches(flag, res.Protocol)
	item := model.LegacyTry{Name: name, Accepted: ok, Protocol: res.Protocol, Cipher: res.Cipher}
	if !ok {
		item.Error = clip(firstNonEmpty(stderr, stdout), 180)
	}
	return item
}

// allSuites is every cipher suite Go implements for a TLS 1.0 to 1.2
// version, the insecure ones included, so the try asks as widely as it can.
func allSuites(v uint16) []uint16 {
	var out []uint16
	for _, list := range [][]*tls.CipherSuite{tls.CipherSuites(), tls.InsecureCipherSuites()} {
		for _, cs := range list {
			if slices.Contains(cs.SupportedVersions, v) {
				out = append(out, cs.ID)
			}
		}
	}
	return out
}

// protocolName is the openssl spelling of a version, which saved records
// and the legacy names already use.
func protocolName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLSv1"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS13:
		return "TLSv1.3"
	}
	return tls.VersionName(v)
}

// opensslCipher is the openssl name of the static RSA suites the legacy
// tries ask for. Other suites keep the IANA name Go reports.
func opensslCipher(id uint16) string {
	switch id {
	case tls.TLS_RSA_WITH_AES_128_CBC_SHA:
		return "AES128-SHA"
	case tls.TLS_RSA_WITH_AES_256_CBC_SHA:
		return "AES256-SHA"
	case tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA:
		return "DES-CBC3-SHA"
	case tls.TLS_RSA_WITH_AES_128_GCM_SHA256:
		return "AES128-GCM-SHA256"
	case tls.TLS_RSA_WITH_AES_256_GCM_SHA384:
		return "AES256-GCM-SHA384"
	case tls.TLS_RSA_WITH_AES_128_CBC_SHA256:
		return "AES128-SHA256"
	}
	return tls.CipherSuiteName(id)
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
