// Package model is the saved record of a pqcheck run.
// Every command writes one of these documents for later analysis.
package model

import (
	"runtime/debug"
	"time"
)

// Version is set at build time with -ldflags "-X github.com/jverhoeks/postquantum/internal/model.Version=v1.2.3".
// Without that, init takes the module version from the build info, so a
// "go install ...@v1.2.3" build reports v1.2.3.
var Version = devVersion

// devVersion is the version of a build that carries no other version.
const devVersion = "0.1.0-dev"

func init() {
	if Version == devVersion {
		Version = moduleVersion(devVersion)
	}
}

func moduleVersion(fallback string) string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		if v := bi.Main.Version; v != "" && v != "(devel)" {
			return v
		}
	}
	return fallback
}

// Chrome stops trusting public CA keys that use ECDSA P-256 on this day.
var ChromeP256Deadline = time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)

// Named P-256 roots called out in the December 2026 surveys of the WebPKI.
var NamedP256Roots = []string{
	"Amazon Root CA 3",
	"GlobalSign ECC Root CA - R4",
	"e-Szigno Root CA 2017",
}

// Score is the encryption grade for one service, certificate, key, or Terraform resource.
// Family is pq-hybrid, pq-pure, elliptic, rsa, or old. Alarm is set when the negotiated
// cryptography is old, when a key or group is P-256, or when the peer still accepts old protocols or ciphers.
type Score struct {
	Name    string   `json:"name"`
	Kind    string   `json:"kind"`
	Points  int      `json:"points"`
	Band    string   `json:"band"` // good, mixed, alarm
	Family  string   `json:"family"`
	Labels  []string `json:"labels"`
	Alarm   bool     `json:"alarm"`
	Reasons []string `json:"reasons"`
	Actions []string `json:"actions,omitempty"`
	Where   string   `json:"where,omitempty"`
	// Parts splits a live service's grade into key exchange, certificate
	// or host key, and the old cryptography it still accepts.
	Parts []Part `json:"parts,omitempty"`
}

// Part is one aspect of a live service's grade. State is pq (post-quantum),
// ok (nothing old found), classical (works, but quantum-vulnerable), or
// broken (old or invalid now).
type Part struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
}

// SANs is every subject alternative name on a certificate.
type SANs struct {
	DNS   []string `json:"dns,omitempty"`
	IP    []string `json:"ip,omitempty"`
	Email []string `json:"email,omitempty"`
	URI   []string `json:"uri,omitempty"`
}

func (s SANs) Count() int {
	return len(s.DNS) + len(s.IP) + len(s.Email) + len(s.URI)
}

// CertRecord is the full analysis record for one certificate.
type CertRecord struct {
	Source             string    `json:"source"`
	Role               string    `json:"role"` // leaf, intermediate, root, standalone
	Depth              int       `json:"depth"`
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	CommonName         string    `json:"common_name,omitempty"`
	Serial             string    `json:"serial"`
	NotBefore          time.Time `json:"not_before"`
	NotAfter           time.Time `json:"not_after"`
	DaysValid          int       `json:"days_valid"`
	DaysRemaining      int       `json:"days_remaining"`
	Expired            bool      `json:"expired"`
	SANs               SANs      `json:"sans"`
	SignatureAlgorithm string    `json:"signature_algorithm"`
	PublicKeyAlgorithm string    `json:"public_key_algorithm"`
	Curve              string    `json:"curve,omitempty"`
	Bits               int       `json:"bits,omitempty"`
	IsCA               bool      `json:"is_ca"`
	SelfSigned         bool      `json:"self_signed"`
	KeyUsage           []string  `json:"key_usage,omitempty"`
	ExtKeyUsage        []string  `json:"ext_key_usage,omitempty"`
	SKI                string    `json:"subject_key_id,omitempty"`
	AKI                string    `json:"authority_key_id,omitempty"`
	AIA                []string  `json:"aia,omitempty"`
	CRL                []string  `json:"crl,omitempty"`
	OCSP               []string  `json:"ocsp,omitempty"`
	SHA256             string    `json:"sha256"`
	SPKISha256         string    `json:"spki_sha256"`
	PEM                string    `json:"pem"`
	P256               bool      `json:"p256"`
	PQSignature        bool      `json:"pq_signature"`
	Family             string    `json:"family"`
	Score              Score     `json:"score"`
}

// LegacyTry is one attempt to speak an old protocol or cipher.
type LegacyTry struct {
	Name      string `json:"name"`
	Accepted  bool   `json:"accepted"`
	Protocol  string `json:"protocol,omitempty"`
	Cipher    string `json:"cipher,omitempty"`
	Error     string `json:"error,omitempty"`
	RawStatus string `json:"raw_status,omitempty"`
}

// Handshake is one remote or local service probe.
type Handshake struct {
	Target         string       `json:"target"`
	Host           string       `json:"host"`
	Port           int          `json:"port"`
	Mode           string       `json:"mode"` // tls, starttls, ssh, tds
	Protocol       string       `json:"protocol,omitempty"`
	Cipher         string       `json:"cipher,omitempty"`
	Group          string       `json:"group,omitempty"`
	Offered        []string     `json:"offered,omitempty"`
	VerifyOK       bool         `json:"verify_ok"`
	VerifyError    string       `json:"verify_error,omitempty"`
	HostnameOK     bool         `json:"hostname_ok"`
	Anchor         string       `json:"anchor,omitempty"`
	PublicWeb      bool         `json:"public_web"`
	Certs          []CertRecord `json:"certs,omitempty"`
	Legacy         []LegacyTry  `json:"legacy,omitempty"`
	AcceptsOld     []string     `json:"accepts_old,omitempty"`
	GroupTries     []GroupTry   `json:"group_tries,omitempty"`
	PQGroups       []string     `json:"pq_groups,omitempty"`
	Fetched        []string     `json:"fetched,omitempty"`
	MissingIssuers []string     `json:"missing_issuers,omitempty"` // intermediates the server did not send
	AcceptsTLS12   bool         `json:"accepts_tls12,omitempty"`   // also accepts TLS 1.2 when 1.3 was negotiated
	ServerAlgos    []string     `json:"server_algos,omitempty"`
	ClientAlgos    []string     `json:"client_algos,omitempty"`
	RemoteSoftware string       `json:"remote_software,omitempty"`
	HostKey        string       `json:"host_key,omitempty"`
	// Engine is the stack that did the handshake: go, or openssl when Go
	// could not complete it.
	Engine string `json:"engine,omitempty"`
	Score  Score  `json:"score"`
}

// GroupTry is one TLS 1.3 handshake that offered a single post-quantum group.
type GroupTry struct {
	Name     string `json:"name"`
	Family   string `json:"family"`
	Accepted bool   `json:"accepted"`
	Error    string `json:"error,omitempty"`
}

// SSHKey is a local public key. Private key bytes are never stored.
type SSHKey struct {
	Path         string `json:"path"`
	Type         string `json:"type"`
	Bits         int    `json:"bits,omitempty"`
	Fingerprint  string `json:"fingerprint,omitempty"`
	Comment      string `json:"comment,omitempty"`
	Public       string `json:"public,omitempty"`
	Cert         bool   `json:"cert,omitempty"`
	Experimental bool   `json:"experimental,omitempty"`
	// Source is "file" or "agent <label>" for a key loaded in an ssh-agent.
	Source string `json:"source,omitempty"`
	Score  Score  `json:"score"`
}

// Table is a compact list printed after the sections, such as the keys
// that need replacing.
type Table struct {
	Title   string     `json:"title"`
	Note    string     `json:"note,omitempty"`
	Columns []string   `json:"columns"`
	Rows    [][]string `json:"rows"`
}

// Listener is a TCP port accepting connections on this machine.
type Listener struct {
	Process string `json:"process"`
	PID     string `json:"pid,omitempty"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	Service string `json:"service,omitempty"`
}

// Database is a local database config or a live SHOW result.
type Database struct {
	Engine  string            `json:"engine"`
	Source  string            `json:"source"`
	Details map[string]string `json:"details,omitempty"`
	Score   Score             `json:"score"`
}

// TFHit is one Terraform resource that declares encryption.
type TFHit struct {
	File    string            `json:"file"`
	Line    int               `json:"line"`
	Address string            `json:"address"`
	Type    string            `json:"type"`
	Name    string            `json:"name"`
	Attrs   map[string]string `json:"attrs,omitempty"`
	Snippet string            `json:"snippet,omitempty"`
	Score   Score             `json:"score"`
}

// CloudResource is one live AWS or Azure object.
type CloudResource struct {
	Provider string            `json:"provider"`
	Kind     string            `json:"kind"`
	ID       string            `json:"id"`
	Region   string            `json:"region,omitempty"`
	Attrs    map[string]string `json:"attrs,omitempty"`
	Score    Score             `json:"score"`
}

// Finding is one line in the human report.
type Finding struct {
	Level   string `json:"level"` // good, mixed, alarm, info
	Code    string `json:"code"`
	Subject string `json:"subject"`
	Detail  string `json:"detail"`
	// Set for a finding built from a score, for the terminal layout.
	Name    string   `json:"name,omitempty"`
	Points  int      `json:"points,omitempty"`
	Reasons []string `json:"reasons,omitempty"`
	Parts   []Part   `json:"parts,omitempty"`
}

// Section is a headed group of findings.
type Section struct {
	Title    string    `json:"title"`
	Notes    []string  `json:"notes,omitempty"`
	Findings []Finding `json:"findings,omitempty"`
}

// Run is the document written for every command.
type Run struct {
	Tool         string          `json:"tool"`
	Version      string          `json:"version"`
	Time         time.Time       `json:"time"`
	Hostname     string          `json:"hostname"`
	Command      string          `json:"command"`
	Args         []string        `json:"args,omitempty"`
	GoVersion    string          `json:"go_version"`
	Sections     []Section       `json:"sections"`
	Handshakes   []Handshake     `json:"handshakes,omitempty"`
	Certificates []CertRecord    `json:"certificates,omitempty"`
	SSHKeys      []SSHKey        `json:"ssh_keys,omitempty"`
	Listeners    []Listener      `json:"listeners,omitempty"`
	Databases    []Database      `json:"databases,omitempty"`
	Terraform    []TFHit         `json:"terraform,omitempty"`
	Cloud        []CloudResource `json:"cloud,omitempty"`
	Tables       []Table         `json:"tables,omitempty"`
	Scores       []Score         `json:"scores"`
	Actions      []string        `json:"actions,omitempty"`
	Summary      map[string]int  `json:"summary"`
	SavedTo      string          `json:"saved_to,omitempty"`
}

// AddCert appends a certificate unless the same SHA-256 is already stored.
func (r *Run) AddCert(c CertRecord) {
	for _, have := range r.Certificates {
		if have.SHA256 != "" && have.SHA256 == c.SHA256 {
			return
		}
	}
	r.Certificates = append(r.Certificates, c)
}

// AddScore records a grade and folds it into the summary later.
func (r *Run) AddScore(s Score) {
	r.Scores = append(r.Scores, s)
	for _, a := range s.Actions {
		if !contains(r.Actions, a) {
			r.Actions = append(r.Actions, a)
		}
	}
}

// Summarize fills Summary from the scores.
func (r *Run) Summarize() {
	sum := map[string]int{}
	for _, s := range r.Scores {
		sum["scores"]++
		if s.Band != "" && s.Band != "alarm" {
			sum[s.Band]++
		}
		if s.Family != "" {
			sum[s.Family]++
		}
		if s.Alarm || s.Band == "alarm" {
			sum["alarm"]++
		}
	}
	for _, sec := range r.Sections {
		for _, f := range sec.Findings {
			if f.Level != "" {
				sum["finding_"+f.Level]++
			}
		}
	}
	r.Summary = sum
}

func contains(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}
