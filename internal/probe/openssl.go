package probe

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// OpenSSLResult is the part of s_client output pqcheck scores.
type OpenSSLResult struct {
	Protocol    string
	Cipher      string
	Group       string
	VerifyOK    bool
	VerifyError string
	PEM         string
	Accepted    bool
}

// Bin resolves the openssl executable.
func Bin(explicit string) string {
	if explicit != "" {
		return explicit
	}
	if v := os.Getenv("PQCHECK_OPENSSL"); v != "" {
		return v
	}
	if p, err := exec.LookPath("openssl"); err == nil {
		return p
	}
	return "openssl"
}

// opensslPath finds an openssl executable for the fallback paths: the
// --openssl flag, then PQCHECK_OPENSSL, then PATH. ok is false when none
// is there, so the caller can say what it could not check.
func opensslPath(explicit string) (string, bool) {
	for _, c := range []string{explicit, os.Getenv("PQCHECK_OPENSSL"), "openssl"} {
		if c == "" {
			continue
		}
		if p, err := exec.LookPath(c); err == nil {
			return p, true
		}
	}
	return "", false
}

// ParseOpenSSL reads s_client stdout and stderr.
// PEM blocks are taken from the text before the second "Server certificate"
// banner so the repeated leaf is not stored twice.
func ParseOpenSSL(stdout, stderr string) OpenSSLResult {
	var r OpenSSLResult
	text := stdout + "\n" + stderr
	for _, line := range strings.Split(text, "\n") {
		l := strings.TrimSpace(line)
		// asciiLower keeps byte offsets: strings.ToLower turns an invalid
		// UTF-8 byte into a 3-byte rune, and indexes into low would then
		// run past l. s_client output carries server-controlled text.
		low := asciiLower(l)
		switch {
		case strings.HasPrefix(low, "protocol ") && strings.Contains(l, ":"):
			r.Protocol = strings.TrimSpace(afterColon(l))
		case strings.HasPrefix(low, "cipher ") && strings.Contains(l, ":") && !strings.Contains(low, "cipher is"):
			if c := strings.TrimSpace(afterColon(l)); realCipher(c) || r.Cipher == "" {
				r.Cipher = c
			}
		case strings.Contains(low, "cipher is "):
			i := strings.Index(low, "cipher is ")
			if c := strings.TrimSpace(l[i+len("cipher is "):]); realCipher(c) || r.Cipher == "" {
				r.Cipher = c
			}
			if r.Protocol == "" {
				r.Protocol = protocolFromBanner(low)
			}
		case strings.Contains(low, "negotiated tls1.3 group:"):
			r.Group = strings.TrimSpace(l[strings.Index(low, "group:")+len("group:"):])
		case strings.HasPrefix(low, "verify return code:"):
			rest := strings.TrimSpace(l[len("Verify return code:"):])
			if strings.HasPrefix(strings.ToLower(l), "verify return code:") {
				rest = strings.TrimSpace(afterColon(l))
			}
			r.VerifyOK = strings.HasPrefix(rest, "0 ") || rest == "0" || strings.HasPrefix(rest, "0(")
			if !r.VerifyOK {
				r.VerifyError = rest
			}
		}
	}
	// A refused handshake still prints "Cipher is (NONE)" and a session
	// block with "Cipher : 0000" and the protocol that was attempted.
	if realCipher(r.Cipher) && r.Protocol != "" {
		r.Accepted = true
	}
	head := stdout
	if i := strings.Index(stdout, "Server certificate"); i >= 0 {
		head = stdout[:i]
	}
	r.PEM = uniquePEM(head)
	return r
}

// realCipher is false for the placeholders s_client prints when no cipher
// was agreed.
func realCipher(c string) bool {
	switch strings.ToUpper(strings.TrimSpace(c)) {
	case "", "(NONE)", "NONE", "0000":
		return false
	}
	return true
}

// STARTTLSRefused reports s_client output where STARTTLS did not happen.
// The generic "didn't find starttls" also appears when the server rejected
// the session, so for SMTP the caller checks the EHLO reply itself first.
func STARTTLSRefused(stdout, stderr string) bool {
	low := strings.ToLower(stdout + "\n" + stderr)
	for _, m := range []string{
		"didn't find starttls",
		"starttls not supported",
		"starttls failed",
		"starttls negotiation failed",
		"server does not support starttls",
		"mysql server does not support ssl",
	} {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

func afterColon(s string) string {
	_, rest, ok := strings.Cut(s, ":")
	if !ok {
		return ""
	}
	return rest
}

func protocolFromBanner(low string) string {
	switch {
	case strings.Contains(low, "tlsv1.3"):
		return "TLSv1.3"
	case strings.Contains(low, "tlsv1.2"):
		return "TLSv1.2"
	case strings.Contains(low, "tlsv1.1"):
		return "TLSv1.1"
	case strings.Contains(low, "tlsv1.0"), strings.Contains(low, "tlsv1/"), strings.Contains(low, "tlsv1,"):
		return "TLSv1"
	case strings.Contains(low, "ssl"):
		return "SSLv3"
	default:
		return ""
	}
}

func uniquePEM(s string) string {
	var b strings.Builder
	seen := map[string]bool{}
	for {
		i := strings.Index(s, "-----BEGIN CERTIFICATE-----")
		if i < 0 {
			break
		}
		j := strings.Index(s[i:], "-----END CERTIFICATE-----")
		if j < 0 {
			break
		}
		j = i + j + len("-----END CERTIFICATE-----")
		block := strings.TrimSpace(s[i:j])
		s = s[j:]
		if seen[block] {
			continue
		}
		seen[block] = true
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(block)
		b.WriteByte('\n')
	}
	return b.String()
}

func runOpenSSL(ctx context.Context, bin string, args []string, timeout time.Duration) (string, string, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func opensslMissing(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "executable file not found") || strings.Contains(err.Error(), "no such file")
}

func connectArgs(t Target, extra ...string) []string {
	args := []string{
		"s_client",
		"-connect", net.JoinHostPort(t.Host, strconv.Itoa(t.Port)),
		"-showcerts",
	}
	// No -verify_ip for an IP target: the chain and name are verified in
	// Go, and LibreSSL rejects the flag, which made every legacy and group
	// try against an IP address fail.
	if t.SNI != "" {
		args = append(args, "-servername", t.SNI)
	}
	if t.StartTLS != "" {
		args = append(args, "-starttls", t.StartTLS)
		if t.StartTLS == "smtp" {
			if name := ehloName(); name != "" {
				args = append(args, "-name", name)
			}
		}
	}
	args = append(args, extra...)
	return args
}

// ehloName is the EHLO name from PQCHECK_EHLO. Empty keeps the s_client
// default (mail.example.com), so the local hostname is not sent.
func ehloName() string {
	v := strings.TrimSpace(os.Getenv("PQCHECK_EHLO"))
	if v == "" || strings.ContainsAny(v, " \t\r\n") || strings.HasPrefix(v, "-") {
		return ""
	}
	return v
}
