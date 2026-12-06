package probe

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

// Target is one remote service to probe.
type Target struct {
	Raw      string
	Display  string
	Host     string
	Port     int
	Mode     string // tls, starttls, ssh, tds, redis
	StartTLS string
	Scheme   string
	SNI      string
}

// Parse reads a URL or host[:port]. Userinfo is dropped.
// A hostname that starts with "-" or contains whitespace is rejected.
// A bare host:22 asks for ssh://host instead of a TLS probe.
func Parse(raw, sni string) (Target, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Target{}, fmt.Errorf("empty target")
	}
	for _, r := range raw {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return Target{}, fmt.Errorf("refusing target %q: it contains whitespace or a control character", raw)
		}
	}
	t := Target{Raw: raw, Display: raw}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return Target{}, fmt.Errorf("parse target: %w", err)
		}
		if u.User != nil {
			u.User = nil
			t.Display = u.String()
		}
		t.Scheme = strings.ToLower(u.Scheme)
		t.Host = u.Hostname()
		if p := u.Port(); p != "" {
			n, err := strconv.Atoi(p)
			if err != nil || n < 1 || n > 65535 {
				return Target{}, fmt.Errorf("bad port in %q", raw)
			}
			t.Port = n
		}
	} else {
		host, port, err := splitHost(raw)
		if err != nil {
			return Target{}, err
		}
		t.Host = host
		t.Port = port
	}
	if t.Host == "" || strings.HasPrefix(t.Host, "-") {
		return Target{}, fmt.Errorf("refusing host %q", t.Host)
	}
	if err := applyScheme(&t); err != nil {
		return Target{}, err
	}
	if net.ParseIP(t.Host) == nil {
		t.SNI = t.Host
	}
	if sni != "" {
		t.SNI = sni
	}
	return t, nil
}

func applyScheme(t *Target) error {
	switch t.Scheme {
	case "", "https", "tls", "smtps", "imaps", "pop3s", "ldaps", "dot", "rediss", "mqtts", "mqtt", "ftps", "mongodb", "mongo":
		if t.Scheme == "mqtt" && t.Port == 0 {
			t.Port = 8883
		}
		t.Mode = "tls"
		if t.Port == 0 {
			t.Port = schemePort(t.Scheme)
		}
		if t.Scheme == "" {
			return bare(t)
		}
	case "ssh":
		t.Mode = "ssh"
		if t.Port == 0 {
			t.Port = 22
		}
	case "smtp":
		t.Mode, t.StartTLS = "starttls", "smtp"
		if t.Port == 0 {
			t.Port = 587
		}
	case "imap":
		t.Mode, t.StartTLS = "starttls", "imap"
		if t.Port == 0 {
			t.Port = 143
		}
	case "pop3":
		t.Mode, t.StartTLS = "starttls", "pop3"
		if t.Port == 0 {
			t.Port = 110
		}
	case "ldap":
		t.Mode, t.StartTLS = "starttls", "ldap"
		if t.Port == 0 {
			t.Port = 389
		}
	case "ftp":
		t.Mode, t.StartTLS = "starttls", "ftp"
		if t.Port == 0 {
			t.Port = 21
		}
	case "postgres", "postgresql":
		t.Mode, t.StartTLS = "starttls", "postgres"
		if t.Port == 0 {
			t.Port = 5432
		}
	case "mysql":
		t.Mode, t.StartTLS = "starttls", "mysql"
		if t.Port == 0 {
			t.Port = 3306
		}
	case "redis":
		t.Mode = "redis"
		if t.Port == 0 {
			t.Port = 6379
		}
	case "mssql", "sqlserver":
		t.Mode = "tds"
		if t.Port == 0 {
			t.Port = 1433
		}
	default:
		return fmt.Errorf("unknown scheme %q", t.Scheme)
	}
	return nil
}

func bare(t *Target) error {
	switch t.Port {
	case 22:
		return fmt.Errorf("port 22 is SSH. Use ssh://%s", t.Host)
	case 0:
		t.Mode = "tls"
		t.Port = 443
	case 587, 25:
		t.Mode, t.StartTLS = "starttls", "smtp"
	case 143:
		t.Mode, t.StartTLS = "starttls", "imap"
	case 110:
		t.Mode, t.StartTLS = "starttls", "pop3"
	case 389:
		t.Mode, t.StartTLS = "starttls", "ldap"
	case 21:
		t.Mode, t.StartTLS = "starttls", "ftp"
	case 5432:
		t.Mode, t.StartTLS = "starttls", "postgres"
	case 3306:
		t.Mode, t.StartTLS = "starttls", "mysql"
	case 6379:
		t.Mode = "redis"
	case 1433:
		t.Mode = "tds"
	default:
		t.Mode = "tls"
	}
	return nil
}

func schemePort(scheme string) int {
	switch scheme {
	case "smtps":
		return 465
	case "imaps":
		return 993
	case "pop3s":
		return 995
	case "ldaps":
		return 636
	case "dot":
		return 853
	case "rediss":
		return 6379
	case "mqtts", "mqtt":
		return 8883
	case "ftps":
		return 990
	case "mongodb", "mongo":
		return 27017
	default:
		return 443
	}
}

func splitHost(raw string) (string, int, error) {
	if strings.HasPrefix(raw, "[") {
		host, port, err := net.SplitHostPort(raw)
		if err != nil {
			return strings.Trim(raw, "[]"), 0, nil
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", 0, fmt.Errorf("bad port in %q", raw)
		}
		return host, n, nil
	}
	if strings.Count(raw, ":") == 1 {
		host, port, _ := strings.Cut(raw, ":")
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", 0, fmt.Errorf("bad port in %q", raw)
		}
		return host, n, nil
	}
	return raw, 0, nil
}
