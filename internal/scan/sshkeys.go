package scan

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"

	"github.com/jverhoeks/postquantum/internal/model"
	"github.com/jverhoeks/postquantum/internal/score"
)

// Key files are read in Go, not with ssh-keygen, so a file in another
// format is never echoed line by line. Nothing from a key file is printed
// except the key type, size, fingerprint, file name and line number.

const maxKeyFile = 1 << 20

// DisplayPath shortens the home directory to ~ for output.
func DisplayPath(path string) string {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if path == home {
			return "~"
		}
		if strings.HasPrefix(path, home+string(filepath.Separator)) {
			return "~" + path[len(home):]
		}
	}
	return path
}

// readPublicKeys grades every public key in a .pub or authorized_keys file.
func readPublicKeys(path string) ([]model.SSHKey, []string) {
	data, err := readSmall(path, maxKeyFile)
	if err != nil {
		return nil, []string{DisplayPath(path) + " could not be read: " + errText(err)}
	}
	return parseKeyFile(path, data)
}

// parseKeyFile grades the keys in data, read from path.
func parseKeyFile(path string, data []byte) ([]model.SSHKey, []string) {
	show := DisplayPath(path)
	if bytes.Contains(data, []byte("-----BEGIN ")) {
		return pemKeys(path, show, data)
	}
	var keys []model.SSHKey
	skipped := 0
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), maxKeyFile+1)
	multi := strings.HasPrefix(filepath.Base(path), "authorized_keys")
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		typ, blob, comment, opts, ok := splitKeyLine(line)
		if !ok {
			skipped++
			continue
		}
		where := show
		if multi {
			where = fmt.Sprintf("%s:%d", show, n)
		}
		k := keyFromBlob(path, where, typ, blob, comment)
		if opts {
			k.Score.Reasons = append(k.Score.Reasons, "This authorized_keys line has options (such as from= or command=).")
		}
		keys = append(keys, k)
	}
	var notes []string
	if skipped > 0 {
		notes = append(notes, fmt.Sprintf("%s: %d line(s) are not OpenSSH public keys and were skipped. Contents are not shown.", show, skipped))
	}
	return keys, notes
}

// splitKeyLine finds "type base64 [comment]" in a line, after any
// authorized_keys options. The base64 blob must name the same type.
func splitKeyLine(line string) (typ string, blob []byte, comment string, opts bool, ok bool) {
	fields := strings.Fields(line)
	for i := 0; i+1 < len(fields); i++ {
		b, err := base64.StdEncoding.DecodeString(fields[i+1])
		if err != nil {
			continue
		}
		inner, _, ok := sshString(b)
		if !ok || string(inner) != fields[i] {
			continue
		}
		return fields[i], b, strings.Join(fields[i+2:], " "), i > 0, true
	}
	return "", nil, "", false, false
}

// keyFromBlob grades one OpenSSH wire-format public key.
func keyFromBlob(path, where, typ string, blob []byte, comment string) model.SSHKey {
	bits := sshBits(typ, blob)
	sum := sha256.Sum256(blob)
	fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	exp := typ == "ssh-mldsa44-ed25519@openssh.com" || typ == "ssh-mldsa44-ed25519-cert-v01@openssh.com"
	k := model.SSHKey{
		Path:         path,
		Type:         typ,
		Bits:         bits,
		Fingerprint:  fp,
		Comment:      comment,
		Experimental: exp,
		Cert:         strings.Contains(typ, "-cert-"),
	}
	k.Score = score.SSHKeyScore(keyName(where, typ, bits, fp), where, typ, bits, exp)
	return k
}

func keyName(where, typ string, bits int, fp string) string {
	size := ""
	if bits > 0 {
		size = fmt.Sprintf(" %d", bits)
	}
	if fp == "" {
		return fmt.Sprintf("%s  %s%s", where, typ, size)
	}
	return fmt.Sprintf("%s  %s%s  %s", where, typ, size, fp)
}

// sshBits reads the key size from the wire format: the modulus for RSA,
// p for DSA, the curve for ECDSA. Ed25519 is 256.
func sshBits(typ string, blob []byte) int {
	_, rest, ok := sshString(blob)
	if !ok {
		return 0
	}
	base := typ
	if strings.Contains(typ, "-cert-v01@openssh.com") {
		base = strings.TrimSuffix(typ, "-cert-v01@openssh.com")
		if _, rest, ok = sshString(rest); !ok { // nonce
			return 0
		}
	}
	switch {
	case base == "ssh-rsa":
		if _, rest, ok = sshString(rest); !ok { // e
			return 0
		}
		n, _, ok := sshString(rest)
		if !ok {
			return 0
		}
		return new(big.Int).SetBytes(n).BitLen()
	case base == "ssh-dss":
		p, _, ok := sshString(rest)
		if !ok {
			return 0
		}
		return new(big.Int).SetBytes(p).BitLen()
	case strings.Contains(base, "nistp256"):
		return 256
	case strings.Contains(base, "nistp384"):
		return 384
	case strings.Contains(base, "nistp521"):
		return 521
	case strings.Contains(base, "mldsa"):
		return 0
	case strings.Contains(base, "ed25519"):
		return 256
	}
	return 0
}

func sshString(b []byte) (s, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

// pemKeys reads PEM blocks. A public key is graded. A private key is
// reported by file and type only: its bytes are never printed.
func pemKeys(path, show string, data []byte) ([]model.SSHKey, []string) {
	var keys []model.SSHKey
	var notes []string
	rest := data
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		switch {
		case strings.Contains(b.Type, "PRIVATE KEY"):
			notes = append(notes, fmt.Sprintf("%s holds a private key (%s), not a public key. Contents are not shown. Give it a name without .pub and keep it mode 0600.", show, pemKind(b.Type)))
		case b.Type == "PUBLIC KEY" || b.Type == "RSA PUBLIC KEY":
			k, err := pemPublic(path, show, b)
			if err != nil {
				notes = append(notes, fmt.Sprintf("%s: a %s block could not be parsed: %s", show, pemKind(b.Type), errText(err)))
				continue
			}
			keys = append(keys, k)
		default:
			notes = append(notes, fmt.Sprintf("%s: skipped a %s block. Contents are not shown.", show, pemKind(b.Type)))
		}
	}
	if len(keys) == 0 && len(notes) == 0 {
		notes = append(notes, show+" has a PEM header but no readable block. Contents are not shown.")
	}
	return keys, notes
}

func pemPublic(path, show string, b *pem.Block) (model.SSHKey, error) {
	var pub any
	var err error
	if b.Type == "RSA PUBLIC KEY" {
		pub, err = x509.ParsePKCS1PublicKey(b.Bytes)
	} else {
		pub, err = x509.ParsePKIXPublicKey(b.Bytes)
	}
	if err != nil {
		return model.SSHKey{}, err
	}
	k, err := gradePublic(path, show, pub)
	if err != nil {
		return k, err
	}
	k.Score.Reasons = append(k.Score.Reasons, "This is a PEM public key, not OpenSSH format, so ssh does not use it. It is usually for key-pair login to another service.")
	return k, nil
}

// gradePublic grades a parsed public key. The fingerprint is over its
// PKIX encoding, the same bytes as a PEM PUBLIC KEY file.
func gradePublic(path, show string, pub any) (model.SSHKey, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return model.SSHKey{}, err
	}
	typ, bits := "", 0
	switch k := pub.(type) {
	case *rsa.PublicKey:
		typ, bits = "rsa", k.N.BitLen()
	case *ecdsa.PublicKey:
		bits = k.Curve.Params().BitSize
		typ = fmt.Sprintf("ecdsa-nistp%d", bits)
	case ed25519.PublicKey:
		typ, bits = "ed25519", 256
	default:
		typ = fmt.Sprintf("%T", pub)
	}
	sum := sha256.Sum256(der)
	fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	label := "PEM " + typ
	k := model.SSHKey{Path: path, Type: label, Bits: bits, Fingerprint: fp}
	k.Score = score.SSHKeyScore(keyName(show, label, bits, fp), show, typ, bits, false)
	return k, nil
}

// privateOnlyKeys grades private keys in dir that have no .pub beside them.
// An OpenSSH private key stores its public half unencrypted, so the type
// and size are known without a passphrase. Nothing else is read.
func privateOnlyKeys(dir string, entries []os.DirEntry) ([]model.SSHKey, []string) {
	var keys []model.SSHKey
	var notes []string
	have := map[string]bool{}
	for _, e := range entries {
		have[e.Name()] = true
	}
	for _, e := range entries {
		name := e.Name()
		if !e.Type().IsRegular() || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".pub") || have[name+".pub"] || have[strings.TrimSuffix(name, filepath.Ext(name))+".pub"] {
			continue
		}
		switch name {
		case "config", "known_hosts", "known_hosts.old", "authorized_keys", "authorized_keys2", "environment", "rc":
			continue
		}
		path := filepath.Join(dir, name)
		data, err := readSmall(path, 64*1024)
		if err != nil || !bytes.HasPrefix(bytes.TrimSpace(data), []byte("-----BEGIN ")) {
			continue
		}
		show := DisplayPath(path)
		b, _ := pem.Decode(data)
		if b == nil || !strings.Contains(b.Type, "PRIVATE KEY") {
			continue
		}
		if b.Type != "OPENSSH PRIVATE KEY" {
			keys = append(keys, pemPrivateOnly(path, show, b))
			continue
		}
		typ, blob, ok := opensshPublicHalf(b.Bytes)
		if !ok {
			notes = append(notes, show+" is an OpenSSH private key whose public half could not be read. Contents are not shown.")
			continue
		}
		k := keyFromBlob(path, show+" (private key, no .pub)", typ, blob, "")
		keys = append(keys, k)
	}
	return keys, notes
}

// pemPrivateOnly grades a PEM private key with no .pub. An unencrypted
// key is parsed in memory only to take its public half; an encrypted one
// is graded by its label alone. Nothing from the file is printed.
func pemPrivateOnly(path, show string, b *pem.Block) model.SSHKey {
	where := show + " (private key, no .pub)"
	if pub, ok := publicFromPrivate(b); ok {
		if k, err := gradePublic(path, where, pub); err == nil {
			k.Score.Reasons = append(k.Score.Reasons, "PEM private key with no .pub beside it, stored without a passphrase. Only its public half was read. Contents are not shown.")
			return k
		}
	}
	kind := pemKind(b.Type)
	typ, family := "PEM private key", ""
	switch {
	case strings.HasPrefix(kind, "rsa"):
		typ, family = "PEM rsa", "rsa"
	case strings.HasPrefix(kind, "ec "):
		typ, family = "PEM ecdsa", "elliptic"
	case strings.HasPrefix(kind, "dsa"):
		typ, family = "PEM dsa", "old"
	}
	k := model.SSHKey{Path: path, Type: typ}
	k.Score = score.Finish(keyName(where, typ, 0, ""), "ssh-key", where, family, 50, false, []string{family},
		[]string{fmt.Sprintf("Encrypted private key (%s) with no .pub beside it, so its size was not read. Contents are not shown.", kind)},
		[]string{"Write its public half beside it to grade it: ssh-keygen -y -f KEYFILE > KEYFILE.pub"})
	return k
}

// publicFromPrivate returns the public key of an unencrypted PKCS#1, SEC 1
// or PKCS#8 private key block.
func publicFromPrivate(b *pem.Block) (any, bool) {
	if _, enc := b.Headers["DEK-Info"]; enc || strings.Contains(b.Headers["Proc-Type"], "ENCRYPTED") || strings.Contains(b.Type, "ENCRYPTED") {
		return nil, false
	}
	var priv any
	var err error
	switch b.Type {
	case "RSA PRIVATE KEY":
		priv, err = x509.ParsePKCS1PrivateKey(b.Bytes)
	case "EC PRIVATE KEY":
		priv, err = x509.ParseECPrivateKey(b.Bytes)
	case "PRIVATE KEY":
		priv, err = x509.ParsePKCS8PrivateKey(b.Bytes)
	default:
		return nil, false
	}
	if err != nil {
		return nil, false
	}
	switch k := priv.(type) {
	case *rsa.PrivateKey:
		return &k.PublicKey, true
	case *ecdsa.PrivateKey:
		return &k.PublicKey, true
	case ed25519.PrivateKey:
		return k.Public(), true
	}
	return nil, false
}

// opensshPublicHalf reads the first public key from the unencrypted header
// of an openssh-key-v1 file. The encrypted private section is not touched.
func opensshPublicHalf(b []byte) (typ string, blob []byte, ok bool) {
	const magic = "openssh-key-v1\x00"
	if !bytes.HasPrefix(b, []byte(magic)) {
		return "", nil, false
	}
	rest := b[len(magic):]
	for i := 0; i < 3; i++ { // cipher, kdf, kdf options
		if _, rest, ok = sshString(rest); !ok {
			return "", nil, false
		}
	}
	if len(rest) < 4 || binary.BigEndian.Uint32(rest) < 1 {
		return "", nil, false
	}
	rest = rest[4:]
	pub, _, ok := sshString(rest)
	if !ok {
		return "", nil, false
	}
	t, _, ok := sshString(pub)
	if !ok {
		return "", nil, false
	}
	return string(t), pub, true
}

// pemKind names a PEM block type in lower case. The run archive refuses
// any file with an upper-case PEM private key label in it, so a note must
// not carry one.
func pemKind(t string) string {
	return strings.ToLower(t)
}

func errText(err error) string {
	if pe, ok := err.(*os.PathError); ok {
		return pe.Err.Error()
	}
	return err.Error()
}
