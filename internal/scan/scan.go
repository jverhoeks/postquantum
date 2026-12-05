// Package scan reads local SSH keys, certificates, listeners, and service config.
package scan

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/jverhoeks/postquantum/internal/certinfo"
	"github.com/jverhoeks/postquantum/internal/model"
	"github.com/jverhoeks/postquantum/internal/score"
)

// SSHKeys reads public keys in dir. Private key bytes are never returned.
// dir defaults to ~/.ssh when empty.
func SSHKeys(dir string) ([]model.SSHKey, []string, error) {
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, nil, err
		}
		dir = filepath.Join(home, ".ssh")
	}
	st, err := os.Stat(dir)
	if err != nil {
		return nil, []string{dir + " is not present."}, nil
	}
	if !st.IsDir() {
		return nil, nil, fmt.Errorf("%s is not a directory", dir)
	}
	var files []string
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	var notes []string
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		path := filepath.Join(dir, name)
		if strings.HasSuffix(name, ".pub") || name == "authorized_keys" || name == "authorized_keys2" {
			files = append(files, path)
		}
	}
	var keys []model.SSHKey
	for _, path := range files {
		got, n := listPublic(path)
		notes = append(notes, n...)
		keys = append(keys, got...)
	}
	if cfg, err := os.ReadFile(filepath.Join(dir, "config")); err == nil {
		if strings.Contains(string(cfg), "ssh-mldsa44-ed25519@openssh.com") {
			notes = append(notes, dir+"/config still names ssh-mldsa44-ed25519@openssh.com. OpenSSH 10.6 removed that experimental name. A server that lists it will not start.")
		}
	}
	return keys, notes, nil
}

func listPublic(path string) ([]model.SSHKey, []string) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ssh-keygen", "-l", "-f", path)
	out, err := cmd.Output()
	if err != nil {
		return fallbackLines(path), []string{"ssh-keygen could not read " + path}
	}
	var keys []model.SSHKey
	text, _ := os.ReadFile(path)
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		bits, fp, comment, typ, ok := parseKeygen(line)
		if !ok {
			continue
		}
		exp := strings.Contains(strings.ToLower(string(text)), "ssh-mldsa44-ed25519@openssh.com") || strings.Contains(typ, "@openssh.com")
		k := model.SSHKey{
			Path:         path,
			Type:         typ,
			Bits:         bits,
			Fingerprint:  fp,
			Comment:      comment,
			Experimental: exp,
			Cert:         strings.Contains(strings.ToLower(typ), "cert"),
		}
		k.Score = score.SSHKeyScore(typ+" "+fp, path, typ, bits, exp)
		keys = append(keys, k)
	}
	return keys, nil
}

func fallbackLines(path string) []model.SSHKey {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var keys []model.SSHKey
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		typ := fields[0]
		exp := strings.Contains(typ, "@openssh.com")
		k := model.SSHKey{Path: path, Type: typ, Experimental: exp}
		k.Score = score.SSHKeyScore(typ, path, typ, 0, exp)
		keys = append(keys, k)
	}
	return keys
}

func parseKeygen(line string) (bits int, fp, comment, typ string, ok bool) {
	open := strings.LastIndex(line, "(")
	close := strings.LastIndex(line, ")")
	if open < 0 || close < open {
		return 0, "", "", "", false
	}
	typ = line[open+1 : close]
	head := strings.TrimSpace(line[:open])
	fields := strings.Fields(head)
	if len(fields) < 2 {
		return 0, "", "", "", false
	}
	n, err := strconv.Atoi(fields[0])
	if err != nil {
		return 0, "", "", "", false
	}
	fp = fields[1]
	comment = strings.TrimSpace(strings.TrimPrefix(head, fields[0]+" "+fields[1]))
	return n, fp, comment, typ, true
}

// ClientSSH reports what this OpenSSH client offers.
func ClientSSH(ctx context.Context) (map[string]string, []string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	ver, _ := exec.CommandContext(ctx, "ssh", "-V").CombinedOutput()
	g, err := exec.CommandContext(ctx, "ssh", "-G", "-F", "/dev/null", "example.invalid").Output()
	if err != nil && len(g) == 0 {
		return nil, nil, fmt.Errorf("ssh -G: %w", err)
	}
	cfg := map[string]string{}
	for _, line := range strings.Split(string(g), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			cfg[fields[0]] = strings.Join(fields[1:], " ")
		}
	}
	notes := []string{}
	if v := strings.TrimSpace(string(ver)); v != "" {
		notes = append(notes, v)
	}
	if q, err := exec.CommandContext(ctx, "ssh", "-Q", "key").Output(); err == nil {
		if !strings.Contains(string(q), "ssh-mldsa44-ed25519") {
			notes = append(notes, "This ssh does not list ssh-mldsa44-ed25519. Hybrid signatures need OpenSSH 10.6 on both ends. Keep Ed25519 until then.")
		} else {
			notes = append(notes, "This ssh can use the hybrid signature ssh-mldsa44-ed25519.")
		}
		if !strings.Contains(string(q), "mlkem768x25519-sha256") && !strings.Contains(cfg["kexalgorithms"], "mlkem768x25519-sha256") {
			notes = append(notes, "mlkem768x25519-sha256 is not in this client's key-exchange list.")
		}
	}
	return cfg, notes, nil
}

// OrderNote describes whether PQ algorithms are first.
func OrderNote(cfg map[string]string) (level, detail, action string) {
	kex := cfg["kexalgorithms"]
	host := cfg["hostkeyalgorithms"]
	if kex == "" && host == "" {
		return "info", "ssh -G did not report algorithm lists.", ""
	}
	var parts []string
	level = "ok"
	if kex != "" {
		first, _, _ := strings.Cut(kex, ",")
		first = strings.ToLower(first)
		if strings.Contains(first, "mlkem") || strings.Contains(first, "sntrup") {
			parts = append(parts, "Key exchange prefers a post-quantum algorithm ("+strings.TrimSpace(strings.Split(kex, ",")[0])+").")
		} else {
			level = "watch"
			parts = append(parts, "Key exchange does not start with a post-quantum algorithm.")
			action = "Put mlkem768x25519-sha256 first in KexAlgorithms, then the other algorithms this ssh lists. Do not set the list to post-quantum only."
		}
	}
	if host != "" {
		items := strings.Split(host, ",")
		at := -1
		for i, it := range items {
			if strings.Contains(it, "mldsa") {
				at = i
				break
			}
		}
		if at == -1 {
			if level == "ok" {
				level = "watch"
			}
			parts = append(parts, "Host key algorithms do not include ssh-mldsa44-ed25519.")
		} else if at > 0 {
			if level == "ok" {
				level = "watch"
			}
			parts = append(parts, "ssh-mldsa44-ed25519 is offered after classical host keys, so a server with both keeps the classical key. Put the hybrid name first, then the rest of the algorithms this ssh actually supports.")
			if action == "" {
				action = "List ssh-mldsa44-ed25519 before the classical host key algorithms. Keep Ed25519 in the list so older servers still work."
			}
		} else {
			parts = append(parts, "Host key algorithms already prefer the hybrid ML-DSA signature.")
		}
	}
	return level, strings.Join(parts, " "), action
}

// Listeners returns TCP listen sockets from lsof.
func Listeners(ctx context.Context) ([]model.Listener, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "lsof", "-nP", "-iTCP", "-sTCP:LISTEN")
	out, err := cmd.Output()
	if err != nil {
		if _, look := exec.LookPath("lsof"); look != nil {
			return nil, fmt.Errorf("lsof is not installed")
		}
		return nil, fmt.Errorf("lsof: %w", err)
	}
	var ls []model.Listener
	for i, line := range strings.Split(string(out), "\n") {
		if i == 0 || strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		addr, port, ok := listenPort(fields)
		if !ok {
			continue
		}
		ls = append(ls, model.Listener{
			Process: fields[0],
			PID:     fields[1],
			Address: addr,
			Port:    port,
			Service: serviceName(port),
		})
	}
	return ls, nil
}

func listenPort(fields []string) (string, int, bool) {
	for _, f := range fields {
		f = strings.TrimSuffix(f, "(LISTEN)")
		f = strings.TrimSpace(f)
		if !strings.Contains(f, ":") {
			continue
		}
		_, p, err := net.SplitHostPort(f)
		if err != nil {
			continue
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			continue
		}
		return f, n, true
	}
	return "", 0, false
}

func serviceName(port int) string {
	switch port {
	case 22:
		return "ssh"
	case 25, 587:
		return "smtp"
	case 443, 8443:
		return "https"
	case 465:
		return "smtps"
	case 993:
		return "imaps"
	case 995:
		return "pop3s"
	case 143:
		return "imap"
	case 110:
		return "pop3"
	case 389:
		return "ldap"
	case 636:
		return "ldaps"
	case 853:
		return "dot"
	case 5432:
		return "postgres"
	case 3306:
		return "mysql"
	case 6379:
		return "redis"
	case 27017:
		return "mongodb"
	case 1433:
		return "mssql"
	case 8883:
		return "mqtts"
	default:
		return ""
	}
}

// ProbeTarget is the pqcheck target string for a local listener, or "" to skip it.
func ProbeTarget(port int) string {
	switch port {
	case 22:
		return "ssh://127.0.0.1"
	case 443:
		return "tls://127.0.0.1:443"
	case 8443:
		return "tls://127.0.0.1:8443"
	case 465:
		return "smtps://127.0.0.1"
	case 587:
		return "smtp://127.0.0.1:587"
	case 993:
		return "imaps://127.0.0.1"
	case 995:
		return "pop3s://127.0.0.1"
	case 636:
		return "ldaps://127.0.0.1"
	case 853:
		return "dot://127.0.0.1"
	case 5432:
		return "postgres://127.0.0.1"
	case 3306:
		return "mysql://127.0.0.1"
	case 6379:
		return "redis://127.0.0.1"
	case 27017:
		return "mongodb://127.0.0.1"
	case 1433:
		return "mssql://127.0.0.1"
	case 8883:
		return "mqtts://127.0.0.1"
	default:
		return ""
	}
}

// CertFiles loads certificates from files and directories.
// Private key blocks are skipped and never returned.
func CertFiles(paths []string) ([]model.CertRecord, []string, error) {
	var files []string
	var notes []string
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			notes = append(notes, p+": "+err.Error())
			continue
		}
		if st.IsDir() {
			filepath.WalkDir(p, func(path string, d os.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					if d != nil && (d.Name() == ".git" || d.Name() == "node_modules") {
						return filepath.SkipDir
					}
					return nil
				}
				if certExt(path) {
					files = append(files, path)
				}
				return nil
			})
			continue
		}
		files = append(files, p)
	}
	now := time.Now()
	var out []model.CertRecord
	for _, f := range files {
		body, err := readSmall(f, maxCertFile)
		if err != nil {
			notes = append(notes, f+": "+err.Error())
			continue
		}
		if looksPrivate(body) && !bytes.Contains(body, []byte("BEGIN CERTIFICATE")) {
			notes = append(notes, f+" is a private key and was not read into the report.")
			continue
		}
		certs, err := certinfo.ParsePEM(body)
		if err != nil {
			continue
		}
		for i, c := range certs {
			rec := certinfo.From(c, f, "standalone", i, now)
			rec.Score = score.CertScore(rec, false, rec.NotAfter, now)
			out = append(out, rec)
		}
	}
	return out, notes, nil
}

func certExt(path string) bool {
	low := strings.ToLower(path)
	return strings.HasSuffix(low, ".crt") || strings.HasSuffix(low, ".cer") || strings.HasSuffix(low, ".pem") || strings.HasSuffix(low, ".cert")
}

func looksPrivate(b []byte) bool {
	s := string(b)
	return strings.Contains(s, "PRIVATE KEY") || strings.Contains(s, "OPENSSH PRIVATE")
}

// TrustStore reads the OpenSSL bundle and, on macOS, the system root keychain.
// PEM is kept for P-256 roots. Other roots keep the subject, curve, and fingerprint.
func TrustStore(ctx context.Context, opensslBin string) ([]model.CertRecord, []string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var notes []string
	var blobs []namedBlob
	if pem, path, err := opensslBundle(ctx, opensslBin); err == nil && len(pem) > 0 {
		blobs = append(blobs, namedBlob{path, pem})
		notes = append(notes, "OpenSSL bundle "+path)
	} else if err != nil {
		notes = append(notes, "OpenSSL bundle: "+err.Error())
	}
	if runtime.GOOS == "darwin" {
		if pem, err := securityRoots(ctx); err == nil && len(pem) > 0 {
			blobs = append(blobs, namedBlob{"SystemRootCertificates.keychain", pem})
			notes = append(notes, "macOS system root keychain")
		} else if err != nil {
			notes = append(notes, "macOS keychain: "+err.Error())
		}
	}
	now := time.Now()
	seen := map[string]bool{}
	var out []model.CertRecord
	for _, b := range blobs {
		certs, err := certinfo.ParsePEM(b.body)
		if err != nil {
			notes = append(notes, b.name+": "+err.Error())
			continue
		}
		for _, c := range certs {
			rec := certinfo.From(c, b.name, "root", 0, now)
			if seen[rec.SHA256] {
				continue
			}
			seen[rec.SHA256] = true
			rec.Score = score.CertScore(rec, true, rec.NotAfter, now)
			if !rec.P256 {
				rec.PEM = ""
			}
			out = append(out, rec)
		}
	}
	return out, notes, nil
}

type namedBlob struct {
	name string
	body []byte
}

func opensslBundle(ctx context.Context, bin string) ([]byte, string, error) {
	if bin == "" {
		bin = "openssl"
	}
	out, err := exec.CommandContext(ctx, bin, "version", "-d").Output()
	if err != nil {
		return nil, "", err
	}
	s := string(out)
	i := strings.Index(s, `"`)
	j := strings.LastIndex(s, `"`)
	if i < 0 || j <= i {
		return nil, "", fmt.Errorf("cannot parse OPENSSLDIR from %q", strings.TrimSpace(s))
	}
	dir := s[i+1 : j]
	path := filepath.Join(dir, "cert.pem")
	body, err := os.ReadFile(path)
	return body, path, err
}

func securityRoots(ctx context.Context) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "security", "find-certificate", "-a", "-p", "/System/Library/Keychains/SystemRootCertificates.keychain")
	return cmd.Output()
}

// SSHD reads sshd -T when it can, and host public keys under /etc/ssh.
func SSHD(ctx context.Context) (map[string]string, []model.SSHKey, []string) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var notes []string
	cfg := map[string]string{}
	out, err := exec.CommandContext(ctx, "sshd", "-T").Output()
	if err != nil || len(out) == 0 {
		notes = append(notes, "sshd -T did not run. Reading /etc/ssh/sshd_config if it is readable. A full effective config needs permission to run sshd -T.")
		if b, rerr := os.ReadFile("/etc/ssh/sshd_config"); rerr == nil {
			for _, line := range strings.Split(string(b), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					cfg[strings.ToLower(fields[0])] = strings.Join(fields[1:], " ")
				}
			}
			if strings.Contains(string(b), "ssh-mldsa44-ed25519@openssh.com") {
				notes = append(notes, "/etc/ssh/sshd_config names the removed experimental algorithm ssh-mldsa44-ed25519@openssh.com. sshd will not start until that name is removed.")
			}
		}
	} else {
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				cfg[fields[0]] = strings.Join(fields[1:], " ")
			}
		}
	}
	matches, _ := filepath.Glob("/etc/ssh/ssh_host_*_key.pub")
	var keys []model.SSHKey
	for _, path := range matches {
		got, n := listPublic(path)
		notes = append(notes, n...)
		keys = append(keys, got...)
	}
	if len(matches) > 0 {
		has := false
		for _, k := range keys {
			if strings.Contains(strings.ToLower(k.Type), "mldsa") {
				has = true
			}
		}
		if !has {
			notes = append(notes, "No hybrid host key in /etc/ssh. ssh-keygen -A creates ssh_host_mldsa44_ed25519_key only when HostKey lines are absent. Explicit HostKey lines replace the defaults, so add the hybrid key beside the Ed25519 key.")
		}
	}
	return cfg, keys, notes
}

// DBConfigs reports local database TLS settings it can see without a password.
func DBConfigs(ctx context.Context) []model.Database {
	var out []model.Database
	for _, path := range []string{"/etc/redis/redis.conf", "/usr/local/etc/redis.conf", "/opt/homebrew/etc/redis.conf"} {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		d := model.Database{Engine: "redis", Source: path, Details: map[string]string{}}
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "#") || line == "" {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 && (fields[0] == "tls-port" || fields[0] == "port" || fields[0] == "tls-cert-file") {
				d.Details[fields[0]] = fields[1]
			}
		}
		if d.Details["tls-port"] == "" || d.Details["tls-port"] == "0" {
			d.Score = score.PlainScore("redis "+path, "database", path, "Redis config has no tls-port. The plaintext port may still be open.")
		} else {
			d.Score = score.MinTLSScore("redis "+path, "database", path, "1.2")
			d.Score.Reasons = append(d.Score.Reasons, "tls-port is set. Confirm the server negotiates X25519MLKEM768.")
		}
		out = append(out, d)
	}
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if _, err := exec.LookPath("psql"); err == nil {
		cmd := exec.CommandContext(cctx, "psql", "-w", "-c", "SHOW ssl")
		outb, err := cmd.CombinedOutput()
		d := model.Database{Engine: "postgres", Source: "psql SHOW ssl", Details: map[string]string{"output": clip(string(outb), 200)}}
		if err != nil {
			d.Details["error"] = clip(err.Error(), 200)
			d.Score = model.Score{Name: "postgres", Kind: "database", Band: "info", Points: 0, Reasons: []string{"psql could not run SHOW ssl. " + clip(string(outb), 160)}}
		} else if strings.Contains(strings.ToLower(string(outb)), "on") {
			d.Score = score.MinTLSScore("postgres", "database", "psql", "1.2")
		} else {
			d.Score = score.PlainScore("postgres", "database", "psql", "Postgres reports ssl off.")
		}
		out = append(out, d)
	}
	return out
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// maxCertFile skips files that cannot be a certificate bundle, so a scan of
// a config tree does not read a large log or archive into memory.
const maxCertFile = 8 << 20

func readSmall(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	if st.Size() > max {
		return nil, fmt.Errorf("larger than %d bytes, skipped", max)
	}
	return io.ReadAll(io.LimitReader(f, max+1))
}
