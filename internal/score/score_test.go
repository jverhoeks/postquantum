package score

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jverhoeks/postquantum/internal/model"
)

func TestSessionPQGood(t *testing.T) {
	leaf := model.CertRecord{CommonName: "www.example", PublicKeyAlgorithm: "ECDSA", Curve: "P-384", Family: "elliptic", SignatureAlgorithm: "ECDSA-SHA384", DaysValid: 90, DaysRemaining: 40}
	s := SessionScore(Session{
		Name: "www.example:443", Kind: "tls", Protocol: "TLSv1.3", Kex: "X25519MLKEM768",
		Leaf: &leaf,
	})
	if s.Alarm || s.Family != "pq-hybrid" || s.Band != "good" || s.Points < 80 {
		t.Fatalf("got %+v", s)
	}
}

func TestP256LeafIsAlarm(t *testing.T) {
	leaf := model.CertRecord{CommonName: "www.example", PublicKeyAlgorithm: "ECDSA", Curve: "P-256", P256: true, Family: "elliptic", SignatureAlgorithm: "ECDSA-SHA256", DaysValid: 90, DaysRemaining: 40}
	s := SessionScore(Session{
		Name: "www.example:443", Kind: "tls", Protocol: "TLSv1.3", Kex: "X25519MLKEM768",
		Leaf: &leaf, LegacyChecked: true,
	})
	if !s.Alarm || s.Family != "pq-hybrid" || s.Band != "alarm" || s.Points > 35 {
		t.Fatalf("got %+v", s)
	}
	parts := partsOf(s)
	if parts["key exchange"].State != "pq" || parts["certificate"].State != "broken" {
		t.Fatalf("parts %+v", s.Parts)
	}
	if hasText(s.Reasons, "this can wait") {
		t.Fatalf("P-256 leaf should not be told to wait: %v", s.Reasons)
	}
	kex := SessionScore(Session{Name: "h", Kind: "tls", Protocol: "TLSv1.3", Kex: "P-256"})
	if !kex.Alarm || kex.Family != "elliptic" || kex.Points > 35 || partsOf(kex)["key exchange"].State != "broken" {
		t.Fatalf("plain P-256 kex %+v", kex)
	}
	hybrid := SessionScore(Session{Name: "h", Kind: "tls", Protocol: "TLSv1.3", Kex: "SecP256r1MLKEM768"})
	if hybrid.Alarm || hybrid.Family != "pq-hybrid" || !hasText(hybrid.Reasons, "protected by ML-KEM") {
		t.Fatalf("hybrid P-256 half %+v", hybrid)
	}
	p384 := SessionScore(Session{Name: "h", Kind: "tls", Protocol: "TLSv1.3", Kex: "P-384"})
	if p384.Alarm || !hasText(p384.Reasons, "interim classical curve") {
		t.Fatalf("P-384 kex %+v", p384)
	}
}

func TestAcceptsOldIsAlarm(t *testing.T) {
	s := SessionScore(Session{
		Name: "www.example:443", Kind: "tls", Protocol: "TLSv1.3", Kex: "X25519MLKEM768",
		AcceptsOld: []string{"TLSv1.0", "AES128-SHA"},
	})
	// Only a downgrade risk: still an alarm, but the points keep the
	// post-quantum key exchange visible (85 - 25 = 60).
	if !s.Alarm || s.Band != "alarm" || s.Points != 60 || s.Family != "pq-hybrid" {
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
	if !s2.Alarm || s2.Points > 35 || !hasText(s2.Reasons, "already an error") {
		t.Fatalf("P-256 CA that dies before the cutoff is still an error: %+v", s2)
	}
	priv := CertScore(ca, false, ca.NotAfter, time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC))
	if !priv.Alarm || !hasText(priv.Reasons, "private CA") {
		t.Fatalf("private P-256 CA %+v", priv)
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
	p256 := PolicyScore("k", "terraform", "a.tf:3", "", "EC_prime256v1", "")
	if !p256.Alarm || p256.Family != "elliptic" || p256.Points > 35 {
		t.Fatalf("P-256 key algo %+v", p256)
	}
	p384 := PolicyScore("k", "terraform", "a.tf:4", "", "EC_secp384r1", "")
	if p384.Alarm || p384.Family != "elliptic" || !hasText(p384.Reasons, "interim classical curve") {
		t.Fatalf("P-384 key algo %+v", p384)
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
		if c.kex == "SecP256r1MLKEM768" && s.Alarm {
			t.Errorf("SecP256r1MLKEM768 should stay a hybrid, not an error: %+v", s)
		}
	}
	key := SSHKeyScore("k", "x", "ecdsa-sha2-nistp256", 256, false)
	if !key.Alarm || key.Points > 35 || !hasText(key.Reasons, "P-256 is an error") {
		t.Errorf("nistp256 key %+v", key)
	}
	wide := SSHKeyScore("k", "x", "ecdsa-sha2-nistp384", 384, false)
	if wide.Alarm || !hasText(wide.Reasons, "interim classical host key") {
		t.Errorf("nistp384 key %+v", wide)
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

func hasText(list []string, sub string) bool {
	for _, s := range list {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func TestRSAKeyExchangeReason(t *testing.T) {
	s := SessionScore(Session{
		Name: "www.example:443", Kind: "tls", Protocol: "TLSv1.3", Kex: "X25519MLKEM768",
		AcceptsOld: []string{"AES256-GCM-SHA384 (RSA key exchange)"},
	})
	if !s.Alarm || !hasText(s.Reasons, "no forward secrecy") || !hasText(s.Actions, "TLS_RSA_WITH_") {
		t.Fatalf("got %+v", s)
	}
	s = SessionScore(Session{Name: "x", Kind: "tls", Protocol: "TLSv1.3", Kex: "X25519MLKEM768", AcceptsOld: []string{"TLSv1.0"}})
	if hasText(s.Reasons, "forward secrecy") {
		t.Fatalf("forward secrecy reason without RSA key exchange: %v", s.Reasons)
	}
}

// TLS 1.2 alongside 1.3 is worth a line, not an alarm or lost points.
func TestAcceptsTLS12(t *testing.T) {
	base := Session{Name: "x", Kind: "tls", Protocol: "TLSv1.3", Kex: "X25519MLKEM768"}
	with := base
	with.AcceptsTLS12 = true
	a, b := SessionScore(base), SessionScore(with)
	if b.Alarm || b.Points != a.Points || !hasText(b.Reasons, "TLS 1.2 cannot carry ML-KEM") {
		t.Fatalf("got %+v", b)
	}
	if hasText(a.Reasons, "TLS 1.2") {
		t.Fatalf("TLS 1.2 reason without the flag: %v", a.Reasons)
	}
}

func TestClassicalAuthReason(t *testing.T) {
	sans := make([]string, 30)
	for i := range sans {
		sans[i] = fmt.Sprintf("h%d.example", i)
	}
	leaf := model.CertRecord{CommonName: "www.example", PublicKeyAlgorithm: "RSA", Bits: 2048, Family: "rsa", SignatureAlgorithm: "SHA256-RSA", DaysValid: 90, DaysRemaining: 40, SANs: model.SANs{DNS: sans}}
	s := SessionScore(Session{Name: "x", Kind: "tls", Protocol: "TLSv1.3", Kex: "X25519MLKEM768", Leaf: &leaf})
	if !hasText(s.Reasons, "classical RSA 2048 key") || !hasText(s.Reasons, "covers 30 names") {
		t.Fatalf("reasons %v", s.Reasons)
	}
	if s.Alarm || s.Family != "pq-hybrid" {
		t.Fatalf("got %+v", s)
	}
	// With classical key exchange the auth line would be noise.
	s = SessionScore(Session{Name: "x", Kind: "tls", Protocol: "TLSv1.3", Kex: "X25519", Leaf: &leaf})
	if hasText(s.Reasons, "proves its identity") {
		t.Fatalf("auth reason on classical kex: %v", s.Reasons)
	}
}

func partsOf(sc model.Score) map[string]model.Part {
	m := map[string]model.Part{}
	for _, p := range sc.Parts {
		m[p.Name] = p
	}
	return m
}

// Server profiles with the expected verdict. The two downgradable servers
// both fail, and the post-quantum one scores higher.
func TestSessionProfiles(t *testing.T) {
	p384 := model.CertRecord{CommonName: "www.example.com", PublicKeyAlgorithm: "ECDSA", Curve: "P-384", Family: "elliptic", SignatureAlgorithm: "ECDSA-SHA384", DaysValid: 90, DaysRemaining: 50}
	p256 := model.CertRecord{CommonName: "www.example.com", PublicKeyAlgorithm: "ECDSA", Curve: "P-256", P256: true, Family: "elliptic", SignatureAlgorithm: "ECDSA-SHA256", DaysValid: 90, DaysRemaining: 50}
	rsa1024 := model.CertRecord{CommonName: "old.example.com", PublicKeyAlgorithm: "RSA", Bits: 1024, Family: "rsa", DaysValid: 365, DaysRemaining: 100}
	cases := []struct {
		name               string
		s                  Session
		alarm              bool
		band               string
		minPts, maxPts     int
		kex, cert, oldPart string
	}{
		{"pq and clean", Session{Kind: "tls", Protocol: "TLSv1.3", Kex: "X25519MLKEM768", Leaf: &p384, LegacyChecked: true},
			false, "good", 80, 100, "pq", "classical", "ok"},
		{"pq but downgradable", Session{Kind: "tls", Protocol: "TLSv1.3", Kex: "X25519MLKEM768", Leaf: &p384, LegacyChecked: true,
			AcceptsOld: []string{"TLSv1.0", "AES128-SHA (RSA key exchange)"}, AcceptsTLS12: true},
			true, "alarm", 60, 60, "pq", "classical", "broken"},
		{"pq but P-256 leaf", Session{Kind: "tls", Protocol: "TLSv1.3", Kex: "X25519MLKEM768", Leaf: &p256, LegacyChecked: true},
			true, "alarm", 0, 35, "pq", "broken", "ok"},
		{"classical but downgradable", Session{Kind: "tls", Protocol: "TLSv1.3", Kex: "X25519", Leaf: &p384, LegacyChecked: true,
			AcceptsOld: []string{"AES128-GCM-SHA256 (RSA key exchange)"}},
			true, "alarm", 35, 35, "classical", "classical", "broken"},
		{"classical, only TLS 1.2 left", Session{Kind: "tls", Protocol: "TLSv1.3", Kex: "X25519", Leaf: &p384, LegacyChecked: true, AcceptsTLS12: true},
			false, "mixed", 36, 79, "classical", "classical", "classical"},
		{"negotiates TLS 1.0", Session{Kind: "tls", Protocol: "TLSv1.0", Kex: "X25519", Leaf: &p384, LegacyChecked: true, AcceptsOld: []string{"TLSv1.0"}},
			true, "alarm", 0, 35, "broken", "classical", "broken"},
		{"small RSA leaf", Session{Kind: "tls", Protocol: "TLSv1.3", Kex: "X25519MLKEM768", Leaf: &rsa1024, LegacyChecked: true},
			true, "alarm", 0, 35, "pq", "broken", "ok"},
		{"legacy not tried", Session{Kind: "tls", Protocol: "TLSv1.3", Kex: "X25519MLKEM768", Leaf: &p384},
			false, "good", 80, 100, "pq", "classical", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.s.Name = "www.example.com"
			sc := SessionScore(c.s)
			if sc.Alarm != c.alarm || sc.Band != c.band || sc.Points < c.minPts || sc.Points > c.maxPts {
				t.Fatalf("alarm %v band %s points %d, want %v %s %d..%d", sc.Alarm, sc.Band, sc.Points, c.alarm, c.band, c.minPts, c.maxPts)
			}
			parts := partsOf(sc)
			if parts["key exchange"].State != c.kex || parts["certificate"].State != c.cert || parts["old crypto"].State != c.oldPart {
				t.Fatalf("parts %+v", sc.Parts)
			}
		})
	}
}

func TestSSHParts(t *testing.T) {
	sc := SessionScore(Session{Name: "ssh://example.com", Kind: "ssh", Protocol: "SSH", Kex: "mlkem768x25519-sha256", HostKey: "ssh-ed25519", AcceptsOld: []string{"ssh-rsa"}})
	parts := partsOf(sc)
	if parts["key exchange"].State != "pq" || parts["host key"].State != "classical" || parts["old crypto"].State != "broken" {
		t.Fatalf("parts %+v", sc.Parts)
	}
	if parts["key exchange"].Detail != "mlkem768x25519-sha256" {
		t.Fatalf("SSH key exchange detail %q", parts["key exchange"].Detail)
	}
	clean := SessionScore(Session{Name: "ssh://example.com", Kind: "ssh", Protocol: "SSH", Kex: "mlkem768x25519-sha256", HostKey: "ssh-mldsa44-ed25519@openssh.com"})
	if p := partsOf(clean); p["host key"].State != "pq" || p["old crypto"].State != "ok" {
		t.Fatalf("parts %+v", clean.Parts)
	}
	nist := SessionScore(Session{Name: "ssh://example.com", Kind: "ssh", Protocol: "SSH", Kex: "mlkem768x25519-sha256", HostKey: "ecdsa-sha2-nistp256"})
	if !nist.Alarm || nist.Points > 35 || partsOf(nist)["host key"].State != "broken" {
		t.Fatalf("nistp256 host key %+v", nist)
	}
	if !hasText(nist.Reasons, "Host key ecdsa-sha2-nistp256.") {
		t.Fatalf("host key line missing: %v", nist.Reasons)
	}
}
