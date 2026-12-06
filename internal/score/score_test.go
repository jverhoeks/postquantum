package score

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jverhoeks/postquantum/internal/model"
)

func TestSessionPQGood(t *testing.T) {
	leaf := model.CertRecord{CommonName: "www.example", PublicKeyAlgorithm: "ECDSA", Curve: "P-256", P256: true, Family: "elliptic", SignatureAlgorithm: "ECDSA-SHA256", DaysValid: 90, DaysRemaining: 40}
	s := SessionScore(Session{
		Name: "www.example:443", Kind: "tls", Protocol: "TLSv1.3", Kex: "X25519MLKEM768",
		Leaf: &leaf,
	})
	if s.Alarm || s.Family != "pq-hybrid" || s.Band != "good" || s.Points < 80 {
		t.Fatalf("got %+v", s)
	}
}

func TestAcceptsOldIsAlarm(t *testing.T) {
	s := SessionScore(Session{
		Name: "www.example:443", Kind: "tls", Protocol: "TLSv1.3", Kex: "X25519MLKEM768",
		AcceptsOld: []string{"TLSv1.0", "AES128-SHA"},
	})
	if !s.Alarm || s.Band != "alarm" || s.Points > 35 || s.Family != "pq-hybrid" {
		t.Fatalf("got %+v", s)
	}
	if !hasLabel(s.Labels, "old") || !hasLabel(s.Labels, "pq-hybrid") {
		t.Fatalf("labels %v", s.Labels)
	}
}

func TestHostKeyIsRecorded(t *testing.T) {
	s := SessionScore(Session{
		Name: "ssh://example", Kind: "ssh", Protocol: "SSH", Kex: "mlkem768x25519-sha256",
		HostKey: "ssh-ed25519",
	})
	found := false
	for _, r := range s.Reasons {
		if r == "Host key ssh-ed25519." {
			found = true
		}
	}
	if !found || s.Alarm {
		t.Fatalf("got %+v", s)
	}
}

func TestEllipticIsMixedNotAlarm(t *testing.T) {
	s := SessionScore(Session{Name: "h", Kind: "tls", Protocol: "TLSv1.3", Kex: "X25519"})
	if s.Alarm || s.Family != "elliptic" || s.Band != "mixed" {
		t.Fatalf("got %+v", s)
	}
}

func TestTLS10Negotiated(t *testing.T) {
	s := SessionScore(Session{Name: "h", Kind: "tls", Protocol: "TLSv1.0", Kex: "X25519"})
	if !s.Alarm || s.Family != "old" {
		t.Fatalf("got %+v", s)
	}
}

func TestCertRSA2048NotAlarm(t *testing.T) {
	s := CertScore(model.CertRecord{
		CommonName: "a", Family: "rsa", PublicKeyAlgorithm: "RSA", Bits: 2048,
		DaysValid: 365, DaysRemaining: 100, SignatureAlgorithm: "SHA256-RSA",
	}, false, time.Time{}, time.Now())
	if s.Alarm || s.Family != "rsa" || s.Band == "alarm" {
		t.Fatalf("got %+v", s)
	}
}

func TestP256CADeadline(t *testing.T) {
	ca := model.CertRecord{
		CommonName: "WE2", IsCA: true, P256: true, Family: "elliptic", Curve: "P-256",
		PublicKeyAlgorithm: "ECDSA", NotAfter: time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC),
		DaysRemaining: 200, DaysValid: 400,
	}
	s := CertScore(ca, true, ca.NotAfter, time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC))
	if !s.Alarm {
		t.Fatalf("expected alarm, got %+v", s)
	}
	early := ca
	early.NotAfter = time.Date(2027, 1, 26, 0, 0, 0, 0, time.UTC)
	s2 := CertScore(early, true, early.NotAfter, time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC))
	if s2.Alarm {
		t.Fatalf("cert that dies before the cutoff should not alarm on the CA rule: %+v", s2)
	}
}

func TestPolicy2016AndPQ(t *testing.T) {
	old := PolicyScore("https", "terraform", "main.tf:1", "ELBSecurityPolicy-2016-08", "", "HTTPS")
	if !old.Alarm || old.Family != "old" {
		t.Fatalf("old %+v", old)
	}
	pq := PolicyScore("https", "terraform", "main.tf:2", "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09", "", "HTTPS")
	if pq.Alarm || pq.Family != "pq-hybrid" || pq.Band != "good" {
		t.Fatalf("pq %+v", pq)
	}
	missing := PolicyScore("https", "terraform", "main.tf:3", "", "", "HTTPS")
	if !missing.Alarm {
		t.Fatalf("missing policy %+v", missing)
	}
}

func TestMinTLS(t *testing.T) {
	old := MinTLSScore("app", "terraform", "a.tf:1", "1.0")
	if !old.Alarm {
		t.Fatalf("%+v", old)
	}
	ok := MinTLSScore("app", "terraform", "a.tf:2", "TLSv1.2_2021")
	if ok.Alarm || ok.Family != "elliptic" {
		t.Fatalf("%+v", ok)
	}
}

func TestKMSKeySpecs(t *testing.T) {
	dsa := PolicyScore("k", "terraform", "a.tf:1", "", "ML_DSA_65", "")
	if dsa.Alarm || dsa.Family != "pq-pure" || dsa.Band != "good" {
		t.Fatalf("mldsa %+v", dsa)
	}
	kem := PolicyScore("k", "terraform", "a.tf:2", "", "ML_KEM_1024", "")
	if kem.Alarm || kem.Family != "pq-pure" {
		t.Fatalf("kem %+v", kem)
	}
}

func TestOldSSHList(t *testing.T) {
	got := OldSSHAlgos([]string{"mlkem768x25519-sha256", "ssh-rsa", "rsa-sha2-256", "diffie-hellman-group1-sha1", "aes128-ctr", "aes128-cbc"})
	if len(got) != 3 {
		t.Fatalf("%v", got)
	}
}

func hasLabel(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

func TestPQSplit(t *testing.T) {
	cases := []struct{ kex, family string }{
		{"X25519MLKEM768", "pq-hybrid"},
		{"mlkem768x25519-sha256", "pq-hybrid"},
		{"sntrup761x25519-sha512", "pq-hybrid"},
		{"SecP256r1MLKEM768", "pq-hybrid"},
		{"MLKEM1024", "pq-pure"},
		{"X25519", "elliptic"},
	}
	for _, c := range cases {
		s := SessionScore(Session{Name: c.kex, Kind: "tls", Protocol: "TLSv1.3", Kex: c.kex})
		if s.Family != c.family {
			t.Errorf("%s family %q, want %q", c.kex, s.Family, c.family)
		}
	}
	if f := SSHKeyScore("k", "x", "ssh-mldsa44-ed25519", 0, false).Family; f != "pq-hybrid" {
		t.Errorf("ssh-mldsa44-ed25519 family %q", f)
	}
	cnsa := PolicyScore("p", "terraform", "a.tf:1", "TLS13-PQ-CNSA2", "", "HTTPS")
	if cnsa.Family != "pq-pure" {
		t.Errorf("CNSA policy family %q", cnsa.Family)
	}
	cert := CertScore(model.CertRecord{CommonName: "ca", PQSignature: true, Family: "pq-pure", SignatureAlgorithm: "ML-DSA-65", DaysValid: 365, DaysRemaining: 300}, false, time.Time{}, time.Time{})
	if cert.Family != "pq-pure" || cert.Band != "good" {
		t.Errorf("ML-DSA cert %+v", cert)
	}
	if !IsPQ("pq-hybrid") || !IsPQ("pq-pure") || IsPQ("pq") || IsPQ("elliptic") {
		t.Error("IsPQ")
	}
}

func TestPQGroupsAreInformational(t *testing.T) {
	s := SessionScore(Session{Name: "x", Kind: "tls", Protocol: "TLSv1.3", Kex: "X25519", PQGroups: []string{"SecP384r1MLKEM1024", "MLKEM1024"}})
	if s.Family != "elliptic" {
		t.Fatalf("family changed by group list: %+v", s)
	}
	joined := fmt.Sprint(s.Reasons, s.Actions)
	for _, want := range []string{"SecP384r1MLKEM1024 (hybrid)", "MLKEM1024 (pure)", "preference"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in %s", want, joined)
		}
	}
}
