package scan

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jverhoeks/postquantum/internal/model"
)

// All keys here are generated per run. No real key is committed.

func sshStr(b []byte) []byte {
	out := make([]byte, 4, 4+len(b))
	binary.BigEndian.PutUint32(out, uint32(len(b)))
	return append(out, b...)
}

func mpint(n *big.Int) []byte {
	b := n.Bytes()
	if len(b) > 0 && b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return sshStr(b)
}

func ed25519Blob(t *testing.T) []byte {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return append(sshStr([]byte("ssh-ed25519")), sshStr(pub)...)
}

func rsaBlob(t *testing.T, bits int) []byte {
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	b := sshStr([]byte("ssh-rsa"))
	b = append(b, mpint(big.NewInt(int64(k.E)))...)
	return append(b, mpint(k.N)...)
}

func ecdsaBlob(t *testing.T) []byte {
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := k.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	b := sshStr([]byte("ecdsa-sha2-nistp384"))
	b = append(b, sshStr([]byte("nistp384"))...)
	return append(b, sshStr(pt)...)
}

func line(typ string, blob []byte, comment string) string {
	return typ + " " + base64.StdEncoding.EncodeToString(blob) + " " + comment
}

func write(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// noLeak fails if any 16-character run of a key file's base64 shows up in
// what pqcheck would print.
func noLeak(t *testing.T, file string, keys []model.SSHKey, notes []string) {
	t.Helper()
	var out strings.Builder
	for _, k := range keys {
		out.WriteString(k.Score.Name + "\n" + k.Score.Where + "\n" + strings.Join(k.Score.Reasons, "\n") + "\n" + strings.Join(k.Score.Actions, "\n") + "\n")
	}
	out.WriteString(strings.Join(notes, "\n"))
	printed := out.String()
	data, _ := os.ReadFile(file)
	for _, f := range strings.Fields(string(data)) {
		if strings.HasPrefix(f, "-----") || len(f) < 16 {
			continue
		}
		if _, err := base64.StdEncoding.DecodeString(f); err != nil && !strings.ContainsAny(f, "+/=") {
			continue
		}
		for i := 0; i+16 <= len(f); i += 8 {
			if strings.Contains(printed, f[i:i+16]) {
				t.Fatalf("output shows key material from %s:\n%s", filepath.Base(file), printed)
			}
		}
	}
}

func TestPublicKeyFile(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		blob   []byte
		typ    string
		bits   int
		family string
	}{
		{ed25519Blob(t), "ssh-ed25519", 256, "elliptic"},
		{rsaBlob(t, 2048), "ssh-rsa", 2048, "rsa"},
		{ecdsaBlob(t), "ecdsa-sha2-nistp384", 384, "elliptic"},
	}
	for _, c := range cases {
		p := write(t, dir, c.typ+".pub", line(c.typ, c.blob, "test@host")+"\n")
		keys, notes := listPublic(p)
		if len(keys) != 1 || len(notes) != 0 {
			t.Fatalf("%s: keys %d notes %v", c.typ, len(keys), notes)
		}
		k := keys[0]
		if k.Type != c.typ || k.Bits != c.bits || k.Score.Family != c.family {
			t.Fatalf("%s: got %s %d %s", c.typ, k.Type, k.Bits, k.Score.Family)
		}
		if !strings.HasPrefix(k.Fingerprint, "SHA256:") || len(k.Fingerprint) != 50 {
			t.Fatalf("fingerprint %q", k.Fingerprint)
		}
		if !strings.Contains(k.Score.Name, c.typ+".pub") || !strings.Contains(k.Score.Name, c.typ) || !strings.Contains(k.Score.Name, k.Fingerprint) {
			t.Fatalf("name does not say file, type and fingerprint: %q", k.Score.Name)
		}
		noLeak(t, p, keys, notes)
	}
}

func TestAuthorizedKeys(t *testing.T) {
	dir := t.TempDir()
	body := strings.Join([]string{
		"# comment line",
		line("ssh-ed25519", ed25519Blob(t), "a@b"),
		"",
		`from="10.0.0.0/8",command="/bin/true" ` + line("ssh-rsa", rsaBlob(t, 1024), "old key"),
		"garbage-line notbase64 at all",
		"ssh-ed25519 " + base64.StdEncoding.EncodeToString([]byte("not a key blob at all, really")),
	}, "\n") + "\n"
	p := write(t, dir, "authorized_keys", body)
	keys, notes := listPublic(p)
	if len(keys) != 2 {
		t.Fatalf("keys %d", len(keys))
	}
	if !strings.Contains(keys[0].Score.Name, "authorized_keys:2") || !strings.Contains(keys[1].Score.Name, "authorized_keys:4") {
		t.Fatalf("line numbers missing: %q %q", keys[0].Score.Name, keys[1].Score.Name)
	}
	if keys[1].Bits != 1024 || !keys[1].Score.Alarm {
		t.Fatalf("1024-bit RSA: bits %d alarm %v", keys[1].Bits, keys[1].Score.Alarm)
	}
	if !strings.Contains(strings.Join(keys[1].Score.Reasons, " "), "options") {
		t.Fatalf("options not noted: %v", keys[1].Score.Reasons)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "2 line(s)") {
		t.Fatalf("notes %v", notes)
	}
	noLeak(t, p, keys, notes)
}

// The bug report: PEM files named .pub were printed line by line as
// "old" SSH keys, base64 and all.
func TestPEMFiles(t *testing.T) {
	dir := t.TempDir()
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&rk.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))
	p := write(t, dir, "service.pub", pubPEM)
	keys, notes := listPublic(p)
	if len(keys) != 1 || len(notes) != 0 {
		t.Fatalf("keys %d notes %v", len(keys), notes)
	}
	if keys[0].Type != "PEM rsa" || keys[0].Bits != 2048 || keys[0].Score.Family != "rsa" {
		t.Fatalf("got %s %d %s", keys[0].Type, keys[0].Bits, keys[0].Score.Family)
	}
	noLeak(t, p, keys, notes)

	pkcs8, err := x509.MarshalPKCS8PrivateKey(rk)
	if err != nil {
		t.Fatal(err)
	}
	privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
	p = write(t, dir, "oops.pub", privPEM)
	keys, notes = listPublic(p)
	if len(keys) != 0 || len(notes) != 1 || !strings.Contains(notes[0], "holds a private key") {
		t.Fatalf("keys %d notes %v", len(keys), notes)
	}
	noLeak(t, p, keys, notes)

	p = write(t, dir, "broken.pub", "-----BEGIN PUBLIC KEY-----\nAAAAAAAAAAAAAAAAAAAAAAAA\n-----END PUBLIC KEY-----\n")
	keys, notes = listPublic(p)
	if len(keys) != 0 || len(notes) != 1 {
		t.Fatalf("keys %d notes %v", len(keys), notes)
	}
	noLeak(t, p, keys, notes)
}

// openssh-key-v1 with cipher none. The private section is filler: the
// reader must not look at it.
func opensshPrivate(pub []byte) string {
	var b []byte
	b = append(b, "openssh-key-v1\x00"...)
	b = append(b, sshStr([]byte("none"))...)
	b = append(b, sshStr([]byte("none"))...)
	b = append(b, sshStr(nil)...)
	b = binary.BigEndian.AppendUint32(b, 1)
	b = append(b, sshStr(pub)...)
	b = append(b, sshStr([]byte("SECRETSECRETSECRETSECRETSECRET"))...)
	return string(pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: b}))
}

func TestSSHKeysDir(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "id_ed25519.pub", line("ssh-ed25519", ed25519Blob(t), "x")+"\n")
	write(t, dir, "id_ed25519", opensshPrivate(ed25519Blob(t)))
	write(t, dir, "deploy_key", opensshPrivate(rsaBlob(t, 3072)))
	write(t, dir, "config", "Host *\n")
	write(t, dir, "svc.pub", line("ssh-ed25519", ed25519Blob(t), "")+"\n")
	write(t, dir, "svc.p8", "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
	write(t, dir, "known_hosts", "h "+line("ssh-ed25519", ed25519Blob(t), "")+"\n")
	keys, notes, err := SSHKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 3 || len(notes) != 0 {
		t.Fatalf("keys %d notes %v", len(keys), notes)
	}
	var found bool
	for _, k := range keys {
		if strings.Contains(k.Score.Name, "deploy_key (private key, no .pub)") {
			found = true
			if k.Type != "ssh-rsa" || k.Bits != 3072 {
				t.Fatalf("deploy_key %s %d", k.Type, k.Bits)
			}
		}
		if strings.Contains(k.Score.Name, "SECRET") {
			t.Fatal("private section printed")
		}
	}
	if !found {
		t.Fatalf("private-only key missing: %v", keys)
	}
}

func TestSSHBitsCert(t *testing.T) {
	inner := rsaBlob(t, 2048)
	_, rest, _ := sshString(inner)
	cert := append(sshStr([]byte("ssh-rsa-cert-v01@openssh.com")), sshStr([]byte("nonce-nonce"))...)
	cert = append(cert, rest...)
	if got := sshBits("ssh-rsa-cert-v01@openssh.com", cert); got != 2048 {
		t.Fatalf("cert bits %d", got)
	}
}

func FuzzReadPublicKeys(f *testing.F) {
	f.Add("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA== x\n")
	f.Add("-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----\n")
	f.Add("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEA\n-----END OPENSSH PRIVATE KEY-----\n")
	f.Add(`command="x" ssh-rsa AAAAB3NzaC1yc2E= c`)
	f.Fuzz(func(t *testing.T, body string) {
		keys, notes := parseKeyFile("/fuzz/authorized_keys", []byte(body))
		for _, k := range keys {
			if k.Bits < 0 || !strings.HasPrefix(k.Fingerprint, "SHA256:") {
				t.Fatalf("key %+v", k)
			}
		}
		for _, n := range notes {
			for _, f := range strings.Fields(body) {
				if len(f) >= 24 && strings.Contains(n, f) {
					t.Fatalf("note echoes input %q: %s", f, n)
				}
			}
		}
		_, _, _ = opensshPublicHalf([]byte(body))
	})
}
