package scan

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeAgent answers one request per connection with reply. The socket
// lives under /tmp: macOS caps unix socket paths near 104 bytes, and
// t.TempDir() can be longer.
func fakeAgent(t *testing.T, reply []byte) (string, *[]byte) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "pqa")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Skipf("unix sockets: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	got := new([]byte)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			var hdr [4]byte
			if _, err := io.ReadFull(c, hdr[:]); err == nil {
				req := make([]byte, binary.BigEndian.Uint32(hdr[:]))
				_, _ = io.ReadFull(c, req)
				*got = req
				out := make([]byte, 4, 4+len(reply))
				binary.BigEndian.PutUint32(out, uint32(len(reply)))
				_, _ = c.Write(append(out, reply...))
			}
			c.Close()
		}
	}()
	return path, got
}

func identitiesAnswer(ids ...[2][]byte) []byte {
	b := []byte{agentIdentitiesAnswer, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(b[1:], uint32(len(ids)))
	for _, id := range ids {
		b = append(b, sshStr(id[0])...)
		b = append(b, sshStr(id[1])...)
	}
	return b
}

func TestAgentKeys(t *testing.T) {
	ed, rs := ed25519Blob(t), rsaBlob(t, 2048)
	path, req := fakeAgent(t, identitiesAnswer(
		[2][]byte{ed, []byte("laptop\x1b[31m key")},
		[2][]byte{rs, []byte("old rsa")},
	))
	keys, err := AgentKeys(context.Background(), Agent{"test", path})
	if err != nil {
		t.Fatal(err)
	}
	if string(*req) != string([]byte{agentRequestIdentities}) {
		t.Fatalf("request %v: only list-identities may be sent", *req)
	}
	if len(keys) != 2 {
		t.Fatalf("%d keys", len(keys))
	}
	if keys[0].Type != "ssh-ed25519" || keys[0].Source != "agent test" || keys[0].Score.Family != "elliptic" {
		t.Fatalf("first key %+v", keys[0])
	}
	if strings.ContainsRune(keys[0].Comment, 0x1b) {
		t.Fatalf("control character kept in comment %q", keys[0].Comment)
	}
	if keys[1].Bits != 2048 || keys[1].Score.Family != "rsa" {
		t.Fatalf("second key %s %d %s", keys[1].Type, keys[1].Bits, keys[1].Score.Family)
	}
}

func TestAgentRefused(t *testing.T) {
	path, _ := fakeAgent(t, []byte{agentFailure})
	if _, err := AgentKeys(context.Background(), Agent{"test", path}); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("err %v", err)
	}
}

func TestAgentMissing(t *testing.T) {
	if _, err := AgentKeys(context.Background(), Agent{"x", "/tmp/pq-no-such-agent.sock"}); err == nil {
		t.Fatal("no error for a missing socket")
	}
}

func TestIdentityAgents(t *testing.T) {
	home := "/h"
	t.Setenv("PQ_SOCK_DIR", "/run/a")
	cfg := `
Host *
  IdentityAgent "~/Library/Group Containers/X.com.1password/t/agent.sock"
  #IdentityAgent ~/commented.sock
Host a
  IdentityAgent=~/sec.sock
Host b
  IdentityAgent none
Host c
  IdentityAgent SSH_AUTH_SOCK
Host d
  identityagent ${PQ_SOCK_DIR}/s # trailing comment
Host e
  IdentityAgent $HOME/e.sock
`
	got := identityAgents([]byte(cfg), home)
	want := []string{"/h/Library/Group Containers/X.com.1password/t/agent.sock", "/h/sec.sock", "/run/a/s", "/h/e.sock"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	if agentLabel(got[0]) != "1Password" {
		t.Fatalf("label %q", agentLabel(got[0]))
	}
}

func TestAgentShortcut(t *testing.T) {
	a, err := AgentShortcut("1password")
	if err != nil || a.Label != "1Password" || !strings.HasSuffix(a.Path, "agent.sock") {
		t.Fatalf("%+v %v", a, err)
	}
	if _, err := AgentShortcut(""); err == nil {
		t.Fatal("empty --agent accepted")
	}
	a, _ = AgentShortcut("/tmp/x.sock")
	if a.Path != "/tmp/x.sock" {
		t.Fatalf("path %q", a.Path)
	}
}

func TestPEMPrivateOnly(t *testing.T) {
	dir := t.TempDir()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	plain := write(t, dir, "svc", string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})))
	write(t, dir, "locked", string(pem.EncodeToMemory(&pem.Block{
		Type:    "RSA PRIVATE KEY",
		Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-128-CBC,00"},
		Bytes:   []byte("not really encrypted, never parsed"),
	})))
	keys, notes, err := SSHKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || len(notes) != 0 {
		t.Fatalf("keys %d notes %v", len(keys), notes)
	}
	noLeak(t, plain, keys, notes)
	for _, k := range keys {
		switch filepath.Base(k.Path) {
		case "svc":
			if k.Bits != 2048 || k.Score.Family != "rsa" || k.Fingerprint == "" {
				t.Fatalf("svc %+v", k)
			}
			if !strings.Contains(strings.Join(k.Score.Reasons, " "), "without a passphrase") {
				t.Fatalf("svc reasons %v", k.Score.Reasons)
			}
		case "locked":
			if k.Bits != 0 || k.Score.Family != "rsa" || !strings.Contains(strings.Join(k.Score.Reasons, " "), "Encrypted") {
				t.Fatalf("locked %+v", k)
			}
		}
	}
}

func FuzzParseIdentities(f *testing.F) {
	f.Add([]byte{agentFailure})
	f.Add([]byte{agentIdentitiesAnswer, 0, 0, 0, 0})
	f.Add([]byte{agentIdentitiesAnswer, 0, 0, 0, 1, 0, 0, 0, 3, 'a', 'b', 'c', 0, 0, 0, 1, 'x'})
	f.Add([]byte{agentIdentitiesAnswer, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) {
		ids, _ := parseIdentities(b)
		if len(ids) > maxAgentKeys {
			t.Fatalf("%d keys", len(ids))
		}
		for _, id := range ids {
			if len([]rune(id.comment)) > 80 || strings.ContainsAny(id.comment, "\x1b\r\n") {
				t.Fatalf("comment %q", id.comment)
			}
		}
	})
}
