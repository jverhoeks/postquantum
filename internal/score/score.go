// Package score grades a service, certificate, key, or Terraform setting.
//
// Families are pq-hybrid, pq-pure, elliptic, rsa, and old. pq-hybrid pairs a
// post-quantum algorithm with a classical one (X25519MLKEM768,
// ssh-mldsa44-ed25519). pq-pure has no classical half (ML-KEM-1024, ML-DSA).
// A result is an alarm when the cryptography itself is old, when the key or
// the negotiated group is P-256, or when a peer that can do better still
// accepts old protocols or ciphers. RSA, and elliptic curves other than
// P-256, are scored on their own and are not alarms by themselves. P-384 is
// the interim classical curve. X25519 and Ed25519 stay mixed.
//
// Points: 80 and above is good, 36 to 79 is mixed, 35 and below is the alarm cap.
// A live service whose only alarm is that it still accepts old protocols or
// ciphers is not capped at 35: it loses 25 points, to at most 60, so a
// post-quantum server that can be downgraded still scores above a classical
// one. It is an alarm all the same.
package score

import (
	"fmt"
	"strings"
	"time"

	"github.com/jverhoeks/postquantum/internal/model"
)

// Session is the negotiated encryption plus what the peer still accepts.
type Session struct {
	Name       string
	Kind       string
	Where      string
	Protocol   string // TLSv1.3, TLSv1.2, TLSv1.1, TLSv1.0, SSLv3, SSH
	Kex        string
	Cipher     string
	Leaf       *model.CertRecord
	Chain      []model.CertRecord
	PublicWeb  bool
	AcceptsOld []string
	// AcceptsTLS12 is set when the server also accepts TLS 1.2 after
	// negotiating TLS 1.3.
	AcceptsTLS12 bool
	PQGroups     []string // post-quantum groups accepted when offered alone
	HostKey      string
	// LegacyChecked is set when the old protocols and ciphers were tried,
	// so an empty AcceptsOld means none was accepted. SSH always checks.
	LegacyChecked bool
	Now           time.Time
}

// Finish clamps an alarm into the bottom band and fills the band name.
func Finish(name, kind, where, family string, points int, alarm bool, labels, reasons, actions []string) model.Score {
	if alarm && points > 35 {
		points = 35
	}
	if points < 0 {
		points = 0
	}
	if points > 100 {
		points = 100
	}
	band := "mixed"
	switch {
	case alarm:
		band = "alarm"
	case points >= 80:
		band = "good"
	}
	return model.Score{
		Name:    name,
		Kind:    kind,
		Points:  points,
		Band:    band,
		Family:  family,
		Labels:  uniq(labels),
		Alarm:   alarm,
		Reasons: reasons,
		Actions: uniq(actions),
		Where:   where,
	}
}

// SessionScore grades a live TLS or SSH service.
func SessionScore(s Session) model.Score {
	now := s.Now
	if now.IsZero() {
		now = time.Now()
	}
	points, family, alarm, labels, reasons, actions := kexBase(s.Kex)
	labels = append(labels, family)
	// hard is an alarm about the live session itself. An alarm that comes
	// only from what the server still accepts is a downgrade risk.
	hard := alarm
	kexAlarm := alarm
	kexFamily := family
	leafBroken, caBroken := false, false

	switch protoFamily(s.Protocol) {
	case "old":
		alarm, hard = true, true
		points = 10
		family = "old"
		labels = append(labels, "old")
		reasons = append(reasons, "Negotiated "+s.Protocol+". Protocols older than TLS 1.2 are broken.")
		actions = append(actions, "Disable SSL and TLS 1.0 and TLS 1.1. Keep TLS 1.3 with a hybrid ML-KEM group.")
	case "tls12":
		points -= 5
		reasons = append(reasons, "Negotiated TLS 1.2. TLS 1.3 is the version that carries hybrid ML-KEM.")
	}

	if s.Cipher != "" && cipherOld(s.Cipher) {
		alarm, hard = true, true
		labels = append(labels, "old")
		reasons = append(reasons, "Negotiated cipher "+s.Cipher+" is an old construction (CBC, 3DES, RC4, or export).")
		actions = append(actions, "Leave only AEAD ciphers: AES-GCM and ChaCha20-Poly1305.")
	}

	if s.Leaf != nil {
		lp, lf, la, lr, lac := certPoints(*s.Leaf, false, now)
		labels = append(labels, lf)
		reasons = append(reasons, "Leaf "+s.Leaf.CommonName+" "+lr)
		if la {
			alarm, hard, leafBroken = true, true, true
			actions = append(actions, lac...)
		}
		_ = lp
		if n := s.Leaf.SANs.Count(); n > 25 {
			reasons = append(reasons, fmt.Sprintf("The leaf covers %d names with one key. A leak of that key exposes all of them, and every rotation touches them all.", n))
		}
		// A P-256 leaf is already an error, so the "this can wait" line would contradict it.
		if IsPQ(family) && !IsPQ(lf) && !s.Leaf.P256 {
			reasons = append(reasons, "Key exchange is post-quantum, but the server proves its identity with a classical "+keyLabel(*s.Leaf)+" key. Recorded traffic stays safe. Forging that identity needs a quantum computer at connection time, so this can wait for post-quantum certificates from the CA.")
		}
	}

	for _, c := range s.Chain {
		if !c.IsCA || !c.P256 {
			continue
		}
		alarmCA, detail, action := p256CA(c, s.PublicWeb, leafUntil(s), now)
		reasons = append(reasons, detail)
		labels = append(labels, "elliptic")
		if alarmCA {
			alarm, hard, caBroken = true, true, true
			actions = append(actions, action)
		}
	}

	if s.HostKey != "" {
		reasons = append(reasons, "Host key "+s.HostKey+".")
		_, _, hostAlarm, hostDetail := sshSig(canonicalSSH(s.HostKey, 0), 0)
		if hostAlarm {
			alarm, hard = true, true
			reasons = append(reasons, hostDetail)
			actions = append(actions, hostKeyAction(s.HostKey))
		}
	}

	if len(s.PQGroups) > 0 {
		var named []string
		for _, g := range s.PQGroups {
			kind := "hybrid"
			if !hasClassicalHalf(norm(g)) {
				kind = "pure"
			}
			named = append(named, g+" ("+kind+")")
		}
		reasons = append(reasons, "Accepts these post-quantum groups when a client offers only that group: "+strings.Join(named, ", ")+".")
		if !IsPQ(family) && family != "old" {
			actions = append(actions, "The server supports "+s.PQGroups[0]+" but did not pick a post-quantum group for a client that offered X25519MLKEM768 alongside X25519. Put the post-quantum groups first in the server's group preference.")
		}
	}

	if len(s.AcceptsOld) > 0 {
		alarm = true
		labels = append(labels, "old")
		reasons = append(reasons, "Still accepts old cryptography: "+strings.Join(s.AcceptsOld, ", ")+".")
		actions = append(actions, "Turn off TLS 1.0, TLS 1.1, CBC and SHA-1 ciphers, and SSH SHA-1 / group1. A modern negotiation does not help clients that can be downgraded.")
		for _, o := range s.AcceptsOld {
			if strings.Contains(o, "RSA key exchange") {
				reasons = append(reasons, "RSA key exchange has no forward secrecy. Anyone who records traffic and later gets the server's private key, by theft or by a quantum computer, can decrypt every recorded session.")
				actions = append(actions, "Turn off the TLS_RSA_WITH_* cipher suites. Keep only ECDHE or hybrid ML-KEM key exchange.")
				break
			}
		}
	}

	if s.AcceptsTLS12 {
		reasons = append(reasons, "Also accepts TLS 1.2. TLS 1.2 cannot carry ML-KEM, so a client that stops at 1.2 gets classical key exchange only.")
		actions = append(actions, "When every client supports TLS 1.3, stop accepting TLS 1.2.")
	}

	if family == "" {
		family = "old"
	}
	parts := sessionParts(s, kexFamily, kexAlarm, leafBroken || caBroken)
	if alarm && !hard {
		points -= 25
		if points > 60 {
			points = 60
		}
		sc := Finish(s.Name, s.Kind, s.Where, family, points, false, labels, reasons, actions)
		sc.Alarm, sc.Band, sc.Parts = true, "alarm", parts
		return sc
	}
	sc := Finish(s.Name, s.Kind, s.Where, family, points, alarm, labels, reasons, actions)
	sc.Parts = parts
	return sc
}

// sessionParts splits a session into key exchange, certificate or host key,
// and old cryptography still accepted. kexAlarm marks an old key exchange
// such as DH group1; authBroken is an alarm on the certificate chain.
func sessionParts(s Session, kexFamily string, kexAlarm, authBroken bool) []model.Part {
	var parts []model.Part

	kex := model.Part{Name: "key exchange", State: "classical", Detail: first(s.Kex, "not reported")}
	if s.Protocol != "" && !strings.HasPrefix(strings.ToUpper(s.Protocol), "SSH") {
		kex.Detail += ", " + s.Protocol
	}
	switch {
	case protoFamily(s.Protocol) == "old" || kexAlarm:
		kex.State = "broken"
	case IsPQ(kexFamily):
		kex.State = "pq"
	}
	parts = append(parts, kex)

	switch {
	case s.Leaf != nil:
		detail := keyLabel(*s.Leaf)
		if s.Leaf.Curve != "" && s.Leaf.PublicKeyAlgorithm != "" && !strings.Contains(detail, s.Leaf.PublicKeyAlgorithm) {
			detail = s.Leaf.PublicKeyAlgorithm + " " + detail
		}
		auth := model.Part{Name: "certificate", State: "classical", Detail: detail}
		_, lf, _, _, _ := certPoints(*s.Leaf, false, time.Time{})
		switch {
		case authBroken:
			auth.State = "broken"
		case IsPQ(lf):
			auth.State = "pq"
		}
		parts = append(parts, auth)
	case s.HostKey != "":
		auth := model.Part{Name: "host key", State: "classical", Detail: s.HostKey}
		h := strings.ToLower(s.HostKey)
		switch {
		case strings.Contains(h, "mldsa") || strings.Contains(h, "slhdsa") || strings.Contains(h, "sphincs"):
			auth.State = "pq"
		case strings.Contains(h, "dss") || strings.Contains(h, "nistp256"):
			auth.State = "broken"
		}
		parts = append(parts, auth)
	}

	old := model.Part{Name: "old crypto"}
	switch {
	case len(s.AcceptsOld) > 0:
		old.State, old.Detail = "broken", "accepts "+strings.Join(s.AcceptsOld, ", ")
	case s.Cipher != "" && cipherOld(s.Cipher):
		old.State, old.Detail = "broken", "negotiated "+s.Cipher
	case s.AcceptsTLS12:
		old.State, old.Detail = "classical", "accepts TLS 1.2, which cannot carry ML-KEM"
	case s.LegacyChecked || s.Kind == "ssh":
		old.State, old.Detail = "ok", "none accepted"
	}
	if old.State != "" {
		parts = append(parts, old)
	}
	return parts
}

// keyLabel names a certificate key for a sentence, such as "RSA 2048".
func keyLabel(c model.CertRecord) string {
	switch {
	case c.Family == "rsa" && c.Bits > 0:
		return fmt.Sprintf("RSA %d", c.Bits)
	case c.Curve != "":
		return c.Curve
	default:
		return c.PublicKeyAlgorithm
	}
}

// CertScore grades a certificate with no live handshake.
func CertScore(c model.CertRecord, publicWeb bool, coveredUntil, now time.Time) model.Score {
	if now.IsZero() {
		now = time.Now()
	}
	points, family, alarm, detail, actions := certPoints(c, true, now)
	reasons := []string{detail}
	labels := []string{family}
	if c.IsCA && c.P256 {
		a, d, act := p256CA(c, publicWeb, coveredUntil, now)
		reasons = append(reasons, d)
		if a {
			alarm = true
			actions = append(actions, act)
		}
	}
	if c.Expired {
		alarm = true
		reasons = append(reasons, "Certificate is expired.")
	}
	return Finish(cnOr(c), "cert", c.Source, family, points, alarm, labels, reasons, actions)
}

// SSHKeyScore grades a local SSH signature key.
func SSHKeyScore(name, where, keyType string, bits int, experimental bool) model.Score {
	canon := canonicalSSH(keyType, bits)
	points, family, alarm, detail := sshSig(canon, bits)
	reasons := []string{detail}
	actions := []string{}
	labels := []string{family}
	if experimental {
		alarm = true
		labels = append(labels, "old")
		reasons = append(reasons, "This is the OpenSSH 10.4 experimental name ssh-mldsa44-ed25519@openssh.com. OpenSSH 10.6 removed it. A server config that still lists it will not start. Regenerate the key.")
		actions = append(actions, "Delete ssh-mldsa44-ed25519@openssh.com keys and config lines, then run: pqcheck gen ssh")
	}
	if family == "elliptic" && strings.Contains(canon, "ed25519") {
		actions = append(actions, "Keep this Ed25519 key for older servers. Add a hybrid key beside it: pqcheck gen ssh --type mldsa44-ed25519")
	}
	if strings.Contains(canon, "nistp256") {
		actions = append(actions, hostKeyAction(canon))
	}
	return Finish(name, "ssh-key", where, family, points, alarm, labels, reasons, actions)
}

// PolicyScore grades a declared TLS policy or minimum version from Terraform or a cloud API.
func PolicyScore(name, kind, where, policy, keyAlgo string, protocol string) model.Score {
	var points int
	var family string
	var alarm bool
	var reasons, actions, labels []string

	if policy != "" {
		p, f, a, detail, action := classifyPolicy(policy)
		points, family, alarm = p, f, a
		labels = append(labels, f)
		reasons = append(reasons, detail)
		if action != "" {
			actions = append(actions, action)
		}
	}
	if protocol != "" && protocol != "HTTPS" && protocol != "TLS" && protocol != "SSL" {
		// caller should skip plain HTTP
	}
	if keyAlgo != "" {
		kp, kf, ka, detail, action := classifyKeyAlgo(keyAlgo)
		labels = append(labels, kf)
		reasons = append(reasons, detail)
		if action != "" {
			actions = append(actions, action)
		}
		if policy == "" {
			points, family = kp, kf
		}
		if ka {
			alarm = true
		}
	}
	if policy == "" && keyAlgo == "" {
		points, family, alarm = 15, "old", true
		labels = []string{"old"}
		reasons = []string{"HTTPS listener has no ssl_policy. Terraform, CloudFormation, and the AWS CLI default that listener to ELBSecurityPolicy-2016-08, which has no TLS 1.3 post-quantum key exchange."}
		actions = []string{"Set ssl_policy = \"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\" on the listener."}
	}
	if family == "" {
		family = "old"
	}
	return Finish(name, kind, where, family, points, alarm, labels, reasons, actions)
}

// MinTLSScore grades a minimum protocol setting such as "1.0" or "TLSv1.2_2021".
func MinTLSScore(name, kind, where, min string) model.Score {
	points, family, alarm, detail, action := classifyMinTLS(min)
	labels := []string{family}
	reasons := []string{detail}
	var actions []string
	if action != "" {
		actions = append(actions, action)
	}
	return Finish(name, kind, where, family, points, alarm, labels, reasons, actions)
}

// PlainScore is the grade for a service that speaks no encryption.
func PlainScore(name, kind, where, detail string) model.Score {
	return Finish(name, kind, where, "old", 0, true, []string{"old"}, []string{detail}, []string{
		"Turn on TLS. For Postgres and MySQL use STARTTLS. For Redis use a TLS port. Prefer TLS 1.3 with X25519MLKEM768.",
	})
}

func kexBase(kex string) (points int, family string, alarm bool, labels, reasons, actions []string) {
	n := norm(kex)
	if n == "" {
		return 40, "elliptic", false, nil, []string{"Key exchange was not reported."}, nil
	}
	switch {
	case strings.Contains(n, "mlkem") || strings.Contains(n, "kyber") || strings.Contains(n, "sntrup"):
		switch {
		case strings.Contains(n, "p256") || strings.Contains(n, "secp256") || strings.Contains(n, "nistp256"):
			return 70, "pq-hybrid", false, []string{"pq-hybrid", "elliptic"}, []string{"Hybrid post-quantum key exchange " + kex + " still uses a P-256 classical half. Recorded traffic stays protected by ML-KEM. Prefer X25519MLKEM768. The P-256 half is the curve to retire."}, nil
		case !hasClassicalHalf(n):
			return 75, "pq-pure", false, []string{"pq-pure"}, []string{"Pure post-quantum key exchange " + kex + " has no classical half. A hybrid is the safer default."}, nil
		default:
			return 85, "pq-hybrid", false, []string{"pq-hybrid"}, []string{"Hybrid post-quantum key exchange " + kex + "."}, nil
		}
	case strings.Contains(n, "p521") || strings.Contains(n, "secp521"):
		return 60, "elliptic", false, []string{"elliptic"}, []string{"Elliptic key exchange " + kex + ". Recorded traffic is exposed to a later quantum computer."}, []string{"Enable the hybrid group X25519MLKEM768 (TLS) or mlkem768x25519-sha256 (SSH)."}
	case strings.Contains(n, "p384") || strings.Contains(n, "secp384"):
		return 60, "elliptic", false, []string{"elliptic"}, []string{"Elliptic P-384 key exchange " + kex + ". P-384 is the interim classical curve. No post-quantum half."}, []string{"Enable the hybrid group X25519MLKEM768 (TLS) or mlkem768x25519-sha256 (SSH)."}
	case n == "x25519" || strings.Contains(n, "curve25519"):
		return 60, "elliptic", false, []string{"elliptic"}, []string{"Elliptic X25519 key exchange. No post-quantum half, so recorded traffic can be decrypted later."}, []string{"Enable the hybrid group X25519MLKEM768 (TLS) or mlkem768x25519-sha256 (SSH)."}
	case strings.Contains(n, "p256") || strings.Contains(n, "prime256") || strings.Contains(n, "secp256"):
		return 35, "elliptic", true, []string{"elliptic"}, []string{"Elliptic P-256 key exchange " + kex + ". P-256 is an error."}, []string{"Enable X25519MLKEM768. Where a hybrid is unavailable, offer P-384 (secp384r1) ahead of P-256 and X25519."}
	case strings.Contains(n, "diffie") || strings.Contains(n, "ffdhe") || strings.Contains(n, "group"):
		old := strings.Contains(n, "sha1") || strings.Contains(n, "group1") || strings.Contains(n, "group14sha1")
		if old {
			return 10, "old", true, []string{"old"}, []string{"Old finite-field key exchange " + kex + "."}, []string{"Remove SHA-1 and group1 key exchange. Use mlkem768x25519-sha256."}
		}
		return 40, "old", false, []string{"old"}, []string{"Finite-field Diffie-Hellman " + kex + " is the pre-elliptic style of key exchange."}, []string{"Prefer mlkem768x25519-sha256, then X25519."}
	default:
		return 40, "elliptic", false, []string{"elliptic"}, []string{"Unclassified key exchange " + kex + "."}, nil
	}
}

func certPoints(c model.CertRecord, standalone bool, now time.Time) (points int, family string, alarm bool, detail string, actions []string) {
	life := fmt.Sprintf("lifetime %d days, %d days remaining", c.DaysValid, c.DaysRemaining)
	if c.Expired {
		alarm = true
		detail = fmt.Sprintf("%s %s is expired (%s).", c.PublicKeyAlgorithm, c.Curve, life)
		return 10, "old", true, detail, []string{"Replace the expired certificate."}
	}
	switch {
	case IsPQ(c.Family):
		family, points = c.Family, 90
		detail = fmt.Sprintf("Post-quantum key %s, signed with %s, %s.", first(c.Curve, c.PublicKeyAlgorithm), c.SignatureAlgorithm, life)
		if !c.PQSignature {
			detail += " The issuer's signature is classical, so the chain is only as strong as that CA key."
		}
	case c.Family == "elliptic" && !c.P256:
		family, points = "elliptic", 70
		detail = fmt.Sprintf("Elliptic %s %s, %s.", c.Curve, c.SignatureAlgorithm, life)
	case c.P256:
		family, points, alarm = "elliptic", 35, true
		detail = fmt.Sprintf("Elliptic P-256 %s, %s. P-256 is an error.", c.SignatureAlgorithm, life)
		if !c.IsCA {
			detail += " Chrome stops trusting public CA keys that use P-256 on 15 March 2027 and has asked sites to move server keys off P-256."
			actions = []string{"Reissue this certificate on P-384, or on RSA of at least 3072 bits."}
		}
	case c.Family == "rsa" && c.Bits > 0 && c.Bits < 2048:
		family, points, alarm = "rsa", 15, true
		detail = fmt.Sprintf("RSA %d is too small, %s.", c.Bits, life)
		actions = []string{"Replace RSA keys shorter than 2048 bits. Use 3072 or more, or ML-DSA for a private CA."}
	case c.Family == "rsa" && c.Bits >= 3072:
		family, points = "rsa", 62
		detail = fmt.Sprintf("RSA %d, %s. Quantum-vulnerable. 3072 is the size Chrome named for replacement CA keys.", c.Bits, life)
	case c.Family == "rsa":
		family, points = "rsa", 50
		bits := c.Bits
		detail = fmt.Sprintf("RSA %d, %s.", bits, life)
	case c.Family == "old":
		family, points, alarm = "old", 10, true
		detail = fmt.Sprintf("Old signature %s, %s.", c.SignatureAlgorithm, life)
		actions = []string{"Replace SHA-1 and DSA certificates."}
	default:
		family, points = "elliptic", 50
		detail = fmt.Sprintf("%s %s, %s.", c.PublicKeyAlgorithm, c.SignatureAlgorithm, life)
	}
	if c.PQSignature && !IsPQ(family) {
		detail += " The issuer signed it with " + c.SignatureAlgorithm + ", but the certificate's own key is classical and quantum-vulnerable."
	}
	if !standalone && IsPQ(family) {
		points = 90
	}
	_ = now
	return points, family, alarm, detail, actions
}

func p256CA(c model.CertRecord, public bool, coveredUntil, now time.Time) (alarm bool, detail, action string) {
	until := c.NotAfter
	if !coveredUntil.IsZero() {
		until = coveredUntil
	}
	name := c.CommonName
	if name == "" {
		name = c.Subject
	}
	named := ""
	for _, n := range model.NamedP256Roots {
		if strings.EqualFold(n, name) || strings.Contains(c.Subject, n) {
			named = " This is one of the three P-256 roots named in the December 2026 WebPKI survey."
			break
		}
	}
	base := fmt.Sprintf("CA %s uses ECDSA P-256.%s", name, named)
	action = "Replace the certificate with a chain whose CA keys are P-384 or RSA of at least 3072 bits, or ML-DSA for a private CA."
	if !public {
		return true, base + " A private CA on P-256 is an error. Issue the next one with ML-DSA-65 or P-384.", "Issue new private CAs with ML-DSA-65 or P-384. pqcheck gen cert --ca --alg mldsa65"
	}
	if until.Before(model.ChromeP256Deadline) {
		return true, fmt.Sprintf("%s This certificate expires %s, before Chrome's 15 March 2027 cutoff, so this copy dies first. P-256 is already an error. Renew onto P-384 or RSA of at least 3072 bits.", base, until.UTC().Format("2006-01-02")), action
	}
	return true, fmt.Sprintf("%s Chrome stops trusting public CA keys that use P-256 on %s. This certificate is still valid that day, and P-256 is an error now.", base, model.ChromeP256Deadline.Format("2006-01-02")), action
}

func hostKeyAction(key string) string {
	if strings.Contains(strings.ToLower(key), "nistp256") {
		return "Replace the host key with ecdsa-sha2-nistp384 or ssh-mldsa44-ed25519. P-256 is an error."
	}
	return "Replace this host key. Use ssh-mldsa44-ed25519 or ecdsa-sha2-nistp384."
}

func leafUntil(s Session) time.Time {
	if s.Leaf != nil {
		return s.Leaf.NotAfter
	}
	return time.Time{}
}

func classifyPolicy(policy string) (points int, family string, alarm bool, detail, action string) {
	n := strings.ToLower(policy)
	switch {
	case strings.Contains(n, "pq"):
		if strings.Contains(n, "cnsa2") || strings.Contains(n, "cnsa-2") {
			return 80, "pq-pure", false, "Policy " + policy + " offers ML-KEM-1024. CNSA 2.0 policies use pure ML-KEM, not a hybrid.", ""
		}
		return 90, "pq-hybrid", false, "Policy " + policy + " offers hybrid post-quantum key exchange.", ""
	case strings.Contains(n, "2016-08") || strings.Contains(n, "2015") || strings.Contains(n, "tls-1-0") || strings.Contains(n, "1-0-2019") || strings.Contains(n, "tlsv1_0"):
		return 15, "old", true, "Policy " + policy + " is an old TLS stack. ELBSecurityPolicy-2016-08 is what Terraform and the AWS CLI still default to, and it has no post-quantum key exchange.", "Set ssl_policy = \"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\"."
	case strings.Contains(n, "appgwsslpolicy20150501") || strings.Contains(n, "appgwsslpolicy20170401"):
		return 15, "old", true, "Application Gateway policy " + policy + " allows TLS older than 1.2.", "Move the gateway to AppGwSslPolicy20220101 or a custom policy with min protocol TLSv1_2, and plan for hybrid ML-KEM."
	case strings.Contains(n, "tls13") || strings.Contains(n, "tls-1-2") || strings.Contains(n, "1-2-") || strings.Contains(n, "20220101"):
		return 60, "elliptic", false, "Policy " + policy + " is modern classical TLS. It does not offer a post-quantum key exchange.", "Move AWS listeners to ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09."
	default:
		return 45, "elliptic", false, "Policy " + policy + " is not a known post-quantum policy.", "Prefer a policy whose name contains PQ, such as ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09."
	}
}

func classifyKeyAlgo(algo string) (points int, family string, alarm bool, detail, action string) {
	n := strings.ToLower(strings.ReplaceAll(algo, "-", "_"))
	switch {
	case strings.Contains(n, "kem") || strings.Contains(n, "kyber"):
		return 75, "pq-pure", false, "Key algorithm " + algo + " is post-quantum key agreement, not a signature.", ""
	case strings.Contains(n, "ml") && strings.Contains(n, "dsa") || strings.Contains(n, "slh"):
		return 90, "pq-pure", false, "Key algorithm " + algo + " is a post-quantum signature.", ""
	case strings.Contains(n, "secp384") || strings.Contains(n, "p_384") || strings.Contains(n, "p384"):
		return 70, "elliptic", false, "Key algorithm " + algo + " is elliptic P-384, the interim classical curve.", ""
	case strings.Contains(n, "prime256") || strings.Contains(n, "secp256") || strings.Contains(n, "p_256") || strings.Contains(n, "p256"):
		return 35, "elliptic", true, "Key algorithm " + algo + " is elliptic P-256. P-256 is an error.", "Reissue on P-384 or RSA of at least 3072 bits. ACM public certificates cannot be ML-DSA. A private certificate can come from an ML-DSA CA."
	case strings.Contains(n, "rsa_1024") || strings.Contains(n, "rsa1024") || strings.Contains(n, "1024"):
		return 15, "rsa", true, "Key algorithm " + algo + " is RSA below 2048 bits.", "Replace this key. Use RSA 3072 or more, or ML-DSA."
	case strings.Contains(n, "rsa_2048") || strings.Contains(n, "rsa2048") || n == "rsa":
		return 50, "rsa", false, "Key algorithm " + algo + " is RSA.", "RSA 2048 is still classical. New CA keys should be 3072 or more, or ML-DSA."
	case strings.Contains(n, "rsa_3072") || strings.Contains(n, "rsa_4096") || strings.Contains(n, "3072") || strings.Contains(n, "4096"):
		return 62, "rsa", false, "Key algorithm " + algo + " is a long RSA key.", ""
	default:
		return 45, "elliptic", false, "Key algorithm " + algo + " is unclassified.", ""
	}
}

func classifyMinTLS(min string) (points int, family string, alarm bool, detail, action string) {
	n := strings.ToLower(strings.ReplaceAll(min, "_", "."))
	n = strings.ReplaceAll(n, "-", ".")
	switch {
	case strings.Contains(n, "ssl"):
		return 10, "old", true, "Minimum protocol " + min + " allows SSL.", "Set the minimum to TLS 1.2, prefer TLS 1.3, and turn off TLS 1.0 and 1.1."
	case strings.Contains(n, "1.3"):
		return 70, "elliptic", false, "Minimum protocol " + min + " is TLS 1.3. That still needs a hybrid ML-KEM group to be post-quantum.", "Confirm the listener policy offers X25519MLKEM768."
	case strings.Contains(n, "1.2"):
		return 60, "elliptic", false, "Minimum protocol " + min + " is TLS 1.2. Old protocols are closed. Post-quantum key exchange is separate.", "Prefer TLS 1.3 and a PQ policy where the platform has one."
	case strings.Contains(n, "1.1") || strings.Contains(n, "1.0") || n == "tlsv1" || strings.HasSuffix(n, "tlsv1"):
		return 10, "old", true, "Minimum protocol " + min + " allows TLS older than 1.2.", "Set the minimum to TLSv1.2 or 1.2. TLS 1.0 and 1.1 should not be accepted."
	default:
		return 40, "elliptic", false, "Minimum protocol " + min + " is not a known value.", ""
	}
}

func protoFamily(p string) string {
	n := strings.ToLower(strings.ReplaceAll(p, " ", ""))
	switch {
	case n == "":
		return ""
	case strings.Contains(n, "1.3") || n == "ssh" || strings.HasPrefix(n, "ssh"):
		return "modern"
	case strings.Contains(n, "1.2"):
		return "tls12"
	case strings.Contains(n, "1.1"), strings.Contains(n, "1.0"), strings.Contains(n, "ssl"), n == "tlsv1":
		return "old"
	default:
		return ""
	}
}

func cipherOld(c string) bool {
	n := strings.ToLower(c)
	switch {
	case strings.Contains(n, "rc4") || strings.Contains(n, "3des") || strings.Contains(n, "des-cbc") || strings.Contains(n, "null") || strings.Contains(n, "export") || strings.Contains(n, "_cbc_") || strings.Contains(n, "-cbc"):
		return true
	case strings.HasSuffix(n, "-sha") && !strings.Contains(n, "sha256") && !strings.Contains(n, "sha384"):
		return true
	default:
		return false
	}
}

// IsPQ reports whether a family is one of the post-quantum families.
func IsPQ(family string) bool {
	return family == "pq-hybrid" || family == "pq-pure"
}

func hasClassicalHalf(n string) bool {
	return strings.Contains(n, "x25519") || strings.Contains(n, "x448") || strings.Contains(n, "p384") || strings.Contains(n, "secp384") || strings.Contains(n, "nistp384") || strings.Contains(n, "sntrup") || strings.Contains(n, "p256") || strings.Contains(n, "secp256")
}

func sshSig(canon string, bits int) (points int, family string, alarm bool, detail string) {
	switch {
	case strings.Contains(canon, "mldsa"):
		return 90, "pq-hybrid", false, "Hybrid ML-DSA-44 and Ed25519 signature. Both ends need OpenSSH 10.6."
	case strings.Contains(canon, "ed25519"):
		return 70, "elliptic", false, "Ed25519 signature. Sound classical key. Quantum-vulnerable. Keep it beside a hybrid key."
	case strings.Contains(canon, "nistp384"):
		return 65, "elliptic", false, canon + " elliptic signature. P-384 is the interim classical host key."
	case strings.Contains(canon, "nistp521"):
		return 65, "elliptic", false, canon + " elliptic signature."
	case strings.Contains(canon, "nistp256"):
		return 35, "elliptic", true, "ECDSA P-256 signature. P-256 is an error. Use ecdsa-sha2-nistp384 or ssh-mldsa44-ed25519."
	case canon == "rsa":
		if bits > 0 && bits < 2048 {
			return 15, "rsa", true, fmt.Sprintf("RSA %d SSH key is too small.", bits)
		}
		if bits >= 3072 {
			return 55, "rsa", false, fmt.Sprintf("RSA %d SSH key.", bits)
		}
		return 50, "rsa", false, fmt.Sprintf("RSA %d SSH key.", bits)
	default:
		return 10, "old", true, "Old SSH key type " + canon + "."
	}
}

func canonicalSSH(keyType string, bits int) string {
	n := strings.ToLower(keyType)
	n = strings.TrimPrefix(n, "sk-")
	n = strings.TrimPrefix(n, "webauthn-")
	if i := strings.Index(n, "@"); i >= 0 {
		n = n[:i]
	}
	n = strings.TrimSuffix(n, "-cert-v01")
	n = strings.TrimSuffix(n, "-cert")
	switch {
	case strings.Contains(n, "mldsa"):
		return "ssh-mldsa44-ed25519"
	case strings.Contains(n, "ed25519"):
		return "ssh-ed25519"
	case strings.Contains(n, "nistp256") || (strings.Contains(n, "ecdsa") && bits == 256):
		return "ecdsa-sha2-nistp256"
	case strings.Contains(n, "nistp384") || (strings.Contains(n, "ecdsa") && bits == 384):
		return "ecdsa-sha2-nistp384"
	case strings.Contains(n, "nistp521") || (strings.Contains(n, "ecdsa") && bits >= 520):
		return "ecdsa-sha2-nistp521"
	case strings.Contains(n, "rsa"):
		return "rsa"
	case strings.Contains(n, "dss") || n == "dsa":
		return "ssh-dss"
	default:
		return n
	}
}

// CanonicalSSH exposes the normalizer for scanners.
func CanonicalSSH(keyType string, bits int) string { return canonicalSSH(keyType, bits) }

// OldSSHAlgos returns the offered SSH algorithms that count as old.
func OldSSHAlgos(offered []string) []string {
	var out []string
	for _, a := range offered {
		n := strings.ToLower(a)
		switch {
		case n == "ssh-rsa" || strings.HasPrefix(n, "ssh-rsa-cert") || n == "ssh-dss" || strings.HasPrefix(n, "ssh-dss"):
			out = append(out, a)
		case strings.Contains(n, "group1") || strings.Contains(n, "group14-sha1") || strings.Contains(n, "group-exchange-sha1"):
			out = append(out, a)
		case strings.Contains(n, "arcfour") || strings.Contains(n, "3des") || strings.HasSuffix(n, "-cbc"):
			out = append(out, a)
		}
	}
	return out
}

func norm(s string) string {
	s = strings.ToLower(s)
	s = strings.ReplaceAll(s, "_", "")
	s = strings.ReplaceAll(s, "-", "")
	s = strings.TrimPrefix(s, "curve")
	return s
}

func cnOr(c model.CertRecord) string {
	if c.CommonName != "" {
		return c.CommonName
	}
	if c.Subject != "" {
		return c.Subject
	}
	return c.SHA256
}

func uniq(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func first(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
