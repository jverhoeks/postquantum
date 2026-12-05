// Package gen creates a hybrid SSH key or a private ML-DSA certificate.
// It does not install trust anchors.
package gen

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jverhoeks/postquantum/internal/certinfo"
	"github.com/jverhoeks/postquantum/internal/model"
	"github.com/jverhoeks/postquantum/internal/score"
)

// SSHOptions is a request to write one SSH key in the working directory
// unless Out says otherwise.
type SSHOptions struct {
	Type         string
	Name         string
	Out          string
	Comment      string
	Passphrase   string
	NoPassphrase bool
	Force        bool
}

// SSHResult is the public half of a new key plus the config text to print.
type SSHResult struct {
	PrivatePath string
	PublicPath  string
	Key         model.SSHKey
	Notes       []string
}

// SSH writes a key with ssh-keygen. The passphrase is passed through
// SSH_ASKPASS, not on the command line.
func SSH(opt SSHOptions) (SSHResult, error) {
	typ, bits, err := sshType(opt.Type)
	if err != nil {
		return SSHResult{}, err
	}
	if opt.Type == "" || opt.Type == "mldsa44-ed25519" {
		out, qerr := exec.Command("ssh", "-Q", "key").Output()
		if qerr == nil && !strings.Contains(string(out), "ssh-mldsa44-ed25519") {
			return SSHResult{}, fmt.Errorf("this ssh does not list ssh-mldsa44-ed25519. OpenSSH 10.6 is required on both ends. Refusing to write a key this client cannot offer")
		}
	}
	pass, err := passphrase(opt.Passphrase, opt.NoPassphrase)
	if err != nil {
		return SSHResult{}, err
	}
	name := opt.Name
	if name == "" {
		name = defaultSSHName(opt.Type)
	}
	path := name
	if opt.Out != "" {
		st, statErr := os.Stat(opt.Out)
		if statErr == nil && st.IsDir() || strings.HasSuffix(opt.Out, "/") {
			path = filepath.Join(opt.Out, name)
		} else {
			path = opt.Out
		}
	}
	if _, err := os.Stat(path); err == nil && !opt.Force {
		return SSHResult{}, fmt.Errorf("%s already exists. Pass --force to replace it", path)
	}
	if opt.Force {
		_ = os.Remove(path)
		_ = os.Remove(path + ".pub")
	}
	args := []string{"-t", typ, "-f", path, "-C", first(opt.Comment, "pqcheck")}
	if bits > 0 {
		args = append(args, "-b", strconv.Itoa(bits))
	}
	var env []string
	if pass == "" {
		args = append(args, "-N", "")
	} else {
		cleanup, askEnv, err := askpassEnv(pass)
		if err != nil {
			return SSHResult{}, err
		}
		defer cleanup()
		env = askEnv
	}
	cmd := exec.Command("ssh-keygen", args...)
	if env != nil {
		cmd.Env = env
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return SSHResult{}, fmt.Errorf("ssh-keygen: %v: %s", err, strings.TrimSpace(string(out)))
	}
	_ = os.Chmod(path, 0o600)
	pub := path + ".pub"
	res := SSHResult{PrivatePath: path, PublicPath: pub}
	if b, err := os.ReadFile(pub); err == nil {
		line := strings.TrimSpace(string(b))
		fields := strings.Fields(line)
		typName := ""
		if len(fields) > 0 {
			typName = fields[0]
		}
		res.Key = model.SSHKey{Path: pub, Type: typName, Public: line, Comment: opt.Comment}
		res.Key.Score = score.SSHKeyScore(typName, pub, typName, 0, strings.Contains(typName, "@openssh.com"))
	}
	res.Notes = sshSnippets()
	res.Notes = append([]string{
		"Wrote " + path + " and " + pub + ".",
		"The private key stays on disk. It is not stored in the pqcheck archive.",
		"Keep an Ed25519 key beside this one so GitHub and older servers still work.",
	}, res.Notes...)
	return res, nil
}

func sshType(v string) (string, int, error) {
	switch strings.ToLower(v) {
	case "", "mldsa44-ed25519":
		return "mldsa44-ed25519", 0, nil
	case "ed25519":
		return "ed25519", 0, nil
	case "ecdsa-p384", "p384":
		return "ecdsa", 384, nil
	case "rsa-4096", "rsa":
		return "rsa", 4096, nil
	case "ecdsa-p256", "p256", "nistp256":
		return "", 0, fmt.Errorf("refusing a new P-256 SSH key. Use mldsa44-ed25519 or ecdsa-p384")
	default:
		return "", 0, fmt.Errorf("unknown ssh key type %q", v)
	}
}

func defaultSSHName(typ string) string {
	switch strings.ToLower(typ) {
	case "ed25519":
		return "id_ed25519"
	case "ecdsa-p384", "p384":
		return "id_ecdsa_p384"
	case "rsa-4096", "rsa":
		return "id_rsa_4096"
	default:
		return "id_mldsa44_ed25519"
	}
}

// CertOptions is a request for one private certificate.
type CertOptions struct {
	Alg          string
	CN           string
	SANs         []string
	Days         int
	CA           bool
	CACert       string
	CAKey        string
	Usage        string
	Name         string
	Out          string
	Passphrase   string
	NoPassphrase bool
	Force        bool
	OpenSSL      string
}

// CertResult is the written certificate. The private key path is returned
// so the caller can print it. The key bytes are not part of the result.
type CertResult struct {
	CertPath string
	KeyPath  string
	Cert     model.CertRecord
	Notes    []string
}

// Cert mints a certificate with Go's ML-DSA, ECDSA, or RSA implementation.
func Cert(opt CertOptions) (CertResult, error) {
	alg := strings.ToLower(opt.Alg)
	if alg == "" {
		alg = "mldsa65"
	}
	pass, err := passphrase(opt.Passphrase, opt.NoPassphrase)
	if err != nil {
		return CertResult{}, err
	}
	priv, pub, err := newKey(alg)
	if err != nil {
		return CertResult{}, err
	}
	days := opt.Days
	if days <= 0 {
		if opt.CA {
			days = 3650
		} else {
			days = 397
		}
	}
	cn := opt.CN
	if cn == "" && len(opt.SANs) > 0 {
		cn = strings.TrimPrefix(opt.SANs[0], "dns:")
	}
	if cn == "" {
		cn = "pqcheck"
	}
	now := time.Now().UTC()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return CertResult{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(time.Duration(days) * 24 * time.Hour),
		BasicConstraintsValid: true,
	}
	if opt.CA {
		tmpl.IsCA = true
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		switch strings.ToLower(opt.Usage) {
		case "client":
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		case "both":
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
		default:
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}
	}
	for _, san := range opt.SANs {
		if err := addSAN(tmpl, san); err != nil {
			return CertResult{}, err
		}
	}
	parent := tmpl
	signer := priv
	if opt.CACert != "" || opt.CAKey != "" {
		if opt.CACert == "" || opt.CAKey == "" {
			return CertResult{}, fmt.Errorf("pass both --ca-cert and --ca-key")
		}
		parent, signer, err = loadCA(opt.CACert, opt.CAKey, pass, opt.OpenSSL)
		if err != nil {
			return CertResult{}, err
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		return CertResult{}, err
	}
	name := opt.Name
	if name == "" {
		name = strings.ReplaceAll(cn, "*", "wildcard")
	}
	name = safeName(name)
	dir := "."
	if opt.Out != "" {
		dir = opt.Out
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return CertResult{}, err
	}
	crtPath := filepath.Join(dir, name+".crt")
	keyPath := filepath.Join(dir, name+".key")
	optPath := filepath.Join(dir, name+"-options.json")
	if !opt.Force {
		for _, p := range []string{crtPath, keyPath} {
			if _, err := os.Stat(p); err == nil {
				return CertResult{}, fmt.Errorf("%s already exists. Pass --force to replace it", p)
			}
		}
	}
	crtPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return CertResult{}, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if pass != "" {
		// Encrypt in memory through openssl's stdin and stdout, so the
		// plaintext key never touches the disk.
		keyPEM, err = encryptKey(keyPEM, opt.OpenSSL, pass)
		if err != nil {
			return CertResult{}, err
		}
	}
	if err := writePrivate(keyPath, keyPEM, opt.Force); err != nil {
		return CertResult{}, err
	}
	if err := os.WriteFile(crtPath, crtPEM, 0o644); err != nil {
		return CertResult{}, err
	}
	doc := map[string]any{
		"alg": alg, "cn": cn, "sans": opt.SANs, "days": days, "ca": opt.CA, "usage": opt.Usage,
	}
	raw, _ := json.MarshalIndent(doc, "", "  ")
	_ = os.WriteFile(optPath, append(raw, '\n'), 0o644)
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return CertResult{}, err
	}
	rec := certinfo.From(parsed, crtPath, roleOf(opt.CA), 0, now)
	res := CertResult{CertPath: crtPath, KeyPath: keyPath, Cert: rec}
	res.Notes = []string{
		"Wrote " + crtPath + ", " + keyPath + ", and " + optPath + ".",
		"This is a private PKI certificate. Public web CAs do not issue ML-DSA, and Chrome will not trust this file as a public site certificate.",
		"pqcheck does not install trust anchors. To test a server: openssl s_server -cert " + crtPath + " -key " + keyPath + " -accept 8443",
		"To verify a leaf you issued from this CA: openssl verify -CAfile " + crtPath + " leaf.crt",
		"Add this CA only to the clients that should trust it. Do not drop it into the system trust store unless every program on the machine should trust it.",
	}
	return res, nil
}

func roleOf(ca bool) string {
	if ca {
		return "root"
	}
	return "leaf"
}

func newKey(alg string) (crypto.Signer, any, error) {
	switch alg {
	case "mldsa44":
		k, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			return nil, nil, err
		}
		return k, k.Public(), nil
	case "mldsa65":
		k, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			return nil, nil, err
		}
		return k, k.Public(), nil
	case "mldsa87":
		k, err := mldsa.GenerateKey(mldsa.MLDSA87())
		if err != nil {
			return nil, nil, err
		}
		return k, k.Public(), nil
	case "ec-p384":
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		return k, k.Public(), nil
	case "ec-p521":
		k, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		return k, k.Public(), nil
	case "rsa-3072":
		k, err := rsa.GenerateKey(rand.Reader, 3072)
		if err != nil {
			return nil, nil, err
		}
		return k, k.Public(), nil
	case "rsa-4096":
		k, err := rsa.GenerateKey(rand.Reader, 4096)
		if err != nil {
			return nil, nil, err
		}
		return k, k.Public(), nil
	case "ec-p256", "p-256", "p256", "prime256v1":
		return nil, nil, fmt.Errorf("refusing a new P-256 certificate. Use ec-p384, ec-p521, or mldsa65. Chrome removes public P-256 CA keys on 15 March 2027")
	default:
		return nil, nil, fmt.Errorf("unknown certificate algorithm %q", alg)
	}
}

func addSAN(tmpl *x509.Certificate, san string) error {
	s := strings.TrimSpace(san)
	switch {
	case strings.HasPrefix(s, "dns:"):
		tmpl.DNSNames = append(tmpl.DNSNames, strings.TrimPrefix(s, "dns:"))
	case strings.HasPrefix(s, "ip:"):
		ip := net.ParseIP(strings.TrimPrefix(s, "ip:"))
		if ip == nil {
			return fmt.Errorf("bad ip SAN %q", s)
		}
		tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
	case strings.HasPrefix(s, "email:"):
		tmpl.EmailAddresses = append(tmpl.EmailAddresses, strings.TrimPrefix(s, "email:"))
	case strings.HasPrefix(s, "uri:"):
		u, err := url.Parse(strings.TrimPrefix(s, "uri:"))
		if err != nil {
			return err
		}
		tmpl.URIs = append(tmpl.URIs, u)
	default:
		if ip := net.ParseIP(s); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if strings.Contains(s, "@") {
			tmpl.EmailAddresses = append(tmpl.EmailAddresses, s)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, s)
		}
	}
	return nil
}

func loadCA(certPath, keyPath, pass, bin string) (*x509.Certificate, crypto.Signer, error) {
	cb, err := os.ReadFile(certPath)
	if err != nil {
		return nil, nil, err
	}
	certs, err := certinfo.ParsePEM(cb)
	if err != nil || len(certs) == 0 {
		return nil, nil, fmt.Errorf("no certificate in %s", certPath)
	}
	kb, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, err
	}
	if bytesHas(kb, "ENCRYPTED PRIVATE KEY") {
		if pass == "" {
			return nil, nil, fmt.Errorf("%s is encrypted. Pass --passphrase or set PQCHECK_PASSPHRASE", keyPath)
		}
		kb, err = decryptKey(kb, pass, bin)
		if err != nil {
			return nil, nil, err
		}
	}
	signer, err := parseSigner(kb)
	if err != nil {
		return nil, nil, err
	}
	return certs[0], signer, nil
}

func parseSigner(pemBytes []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("no PEM private key")
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		s, ok := k.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("key does not sign")
		}
		return s, nil
	}
	if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	return nil, fmt.Errorf("unrecognized private key")
}

// decryptKey turns an encrypted PKCS#8 PEM into plaintext PEM in memory.
// Input and output go through openssl's stdin and stdout.
func decryptKey(pemBytes []byte, pass, bin string) ([]byte, error) {
	out, err := opensslPkey(bin, pemBytes, pass, "-passin", "env:PQCHECK_PASSPHRASE",
		// OpenSSL writes ML-DSA keys as seed plus expanded key by default.
		// Go reads the seed-only form.
		"-provparam", "ml-dsa.output_formats=seed-only")
	if err != nil {
		return nil, fmt.Errorf("openssl could not decrypt the CA key: %w", err)
	}
	return out, nil
}

// encryptKey returns the key as an AES-256 encrypted PKCS#8 PEM.
func encryptKey(pemBytes []byte, bin, pass string) ([]byte, error) {
	out, err := opensslPkey(bin, pemBytes, pass, "-aes-256-cbc", "-passout", "env:PQCHECK_PASSPHRASE")
	if err != nil {
		return nil, fmt.Errorf("openssl could not encrypt the key: %w", err)
	}
	if !bytesHas(out, "ENCRYPTED PRIVATE KEY") {
		return nil, fmt.Errorf("openssl did not return an encrypted key")
	}
	return out, nil
}

func opensslPkey(bin string, in []byte, pass string, args ...string) ([]byte, error) {
	if bin == "" {
		bin = "openssl"
	}
	cmd := exec.Command(bin, append([]string{"pkey"}, args...)...)
	cmd.Env = append(os.Environ(), "PQCHECK_PASSPHRASE="+pass)
	cmd.Stdin = bytes.NewReader(in)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// writePrivate creates the key file with mode 0600. With force, an old file
// is removed first so its mode and owner are not inherited.
func writePrivate(path string, data []byte, force bool) error {
	if force {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}

// safeName keeps a file name inside the output directory.
func safeName(name string) string {
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), ".-")
	if out == "" {
		return "pqcheck"
	}
	return out
}

func passphrase(flag string, none bool) (string, error) {
	if none && flag != "" {
		return "", fmt.Errorf("pass only one of --passphrase and --no-passphrase")
	}
	if none {
		return "", nil
	}
	if flag != "" {
		return flag, nil
	}
	if v := os.Getenv("PQCHECK_PASSPHRASE"); v != "" {
		return v, nil
	}
	return "", fmt.Errorf("pass --no-passphrase, or --passphrase, or set PQCHECK_PASSPHRASE. An empty passphrase has to be explicit")
}

func askpassEnv(pass string) (func(), []string, error) {
	f, err := os.CreateTemp("", "pqcheck-askpass-*")
	if err != nil {
		return nil, nil, err
	}
	if _, err := f.WriteString("#!/bin/sh\nprintf '%s\\n' \"$PQCHECK_PASSPHRASE\"\n"); err != nil {
		f.Close()
		os.Remove(f.Name())
		return nil, nil, err
	}
	f.Close()
	if err := os.Chmod(f.Name(), 0o700); err != nil {
		os.Remove(f.Name())
		return nil, nil, err
	}
	env := append(os.Environ(),
		"PQCHECK_PASSPHRASE="+pass,
		"SSH_ASKPASS="+f.Name(),
		"SSH_ASKPASS_REQUIRE=force",
		"DISPLAY=pqcheck",
	)
	return func() { os.Remove(f.Name()) }, env, nil
}

func sshSnippets() []string {
	kex := sshQ("kex")
	keys := sshQ("key")
	kex = prefer(kex, []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"})
	keys = prefer(keys, []string{"ssh-mldsa44-ed25519", "ssh-mldsa44-ed25519-cert"})
	var notes []string
	notes = append(notes, "Client snippet, built from this machine's ssh -Q. Unknown names are left out because an unknown name in sshd_config can stop sshd from starting.")
	if len(kex) > 0 {
		notes = append(notes, "KexAlgorithms "+strings.Join(kex, ","))
	}
	if len(keys) > 0 {
		notes = append(notes, "HostKeyAlgorithms "+strings.Join(keys, ","))
		notes = append(notes, "PubkeyAcceptedAlgorithms "+strings.Join(keys, ","))
	}
	notes = append(notes, "Do not set KexAlgorithms to the post-quantum name only. Older servers still need a classical algorithm later in the list.")
	notes = append(notes, "On a server with explicit HostKey lines, add HostKey /etc/ssh/ssh_host_mldsa44_ed25519_key beside the Ed25519 line. ssh-keygen -A does not add it when HostKey lines are already present.")
	return notes
}

func sshQ(kind string) []string {
	out, err := exec.Command("ssh", "-Q", kind).Output()
	if err != nil {
		return nil
	}
	var list []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			list = append(list, line)
		}
	}
	return list
}

func prefer(have, front []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, want := range front {
		for _, h := range have {
			if h == want && !seen[h] {
				out = append(out, h)
				seen[h] = true
			}
		}
	}
	for _, h := range have {
		if !seen[h] {
			out = append(out, h)
			seen[h] = true
		}
	}
	return out
}

func first(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func bytesHas(b []byte, s string) bool {
	return strings.Contains(string(b), s)
}
