// Package certinfo turns an X.509 certificate into a saved record:
// names, dates, lifetime, the public key family, and the PEM.
package certinfo

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/jverhoeks/postquantum/internal/model"
)

// From builds a CertRecord. now is the clock used for days remaining.
func From(cert *x509.Certificate, source, role string, depth int, now time.Time) model.CertRecord {
	if now.IsZero() {
		now = time.Now()
	}
	alg, curve, bits, keyPQ := keyInfo(cert.PublicKey)
	sig := cert.SignatureAlgorithm.String()
	pq := pqName(sig)
	family := familyOf(alg, curve, keyPQ, sig)
	p256 := curve == "P-256" || strings.EqualFold(curve, "prime256v1")
	sans := model.SANs{
		DNS:   append([]string{}, cert.DNSNames...),
		Email: append([]string{}, cert.EmailAddresses...),
	}
	for _, ip := range cert.IPAddresses {
		sans.IP = append(sans.IP, ip.String())
	}
	for _, u := range cert.URIs {
		if u != nil {
			sans.URI = append(sans.URI, u.String())
		}
	}
	rec := model.CertRecord{
		Source:             source,
		Role:               role,
		Depth:              depth,
		Subject:            cert.Subject.String(),
		Issuer:             cert.Issuer.String(),
		CommonName:         cert.Subject.CommonName,
		Serial:             strings.ToUpper(hex.EncodeToString(cert.SerialNumber.Bytes())),
		NotBefore:          cert.NotBefore.UTC(),
		NotAfter:           cert.NotAfter.UTC(),
		DaysValid:          days(cert.NotBefore, cert.NotAfter),
		DaysRemaining:      days(now, cert.NotAfter),
		Expired:            now.After(cert.NotAfter),
		SANs:               sans,
		SignatureAlgorithm: sig,
		PublicKeyAlgorithm: alg,
		Curve:              curve,
		Bits:               bits,
		IsCA:               cert.IsCA,
		SelfSigned:         cert.CheckSignatureFrom(cert) == nil,
		KeyUsage:           keyUsage(cert.KeyUsage),
		ExtKeyUsage:        extKeyUsage(cert.ExtKeyUsage),
		SKI:                hex.EncodeToString(cert.SubjectKeyId),
		AKI:                hex.EncodeToString(cert.AuthorityKeyId),
		AIA:                append([]string{}, cert.IssuingCertificateURL...),
		CRL:                append([]string{}, cert.CRLDistributionPoints...),
		OCSP:               append([]string{}, cert.OCSPServer...),
		SHA256:             fingerprint(cert.Raw),
		SPKISha256:         fingerprint(cert.RawSubjectPublicKeyInfo),
		PEM:                string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})),
		P256:               p256,
		PQSignature:        pq,
		Family:             family,
	}
	return rec
}

// ParsePEM returns every certificate in a PEM bundle, in order.
func ParsePEM(data []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, cert)
	}
	if len(out) == 0 {
		// DER
		if cert, err := x509.ParseCertificate(data); err == nil {
			return []*x509.Certificate{cert}, nil
		}
		return nil, fmt.Errorf("no certificates found")
	}
	return out, nil
}

func keyInfo(pub any) (alg, curve string, bits int, pq bool) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return "RSA", "", k.N.BitLen(), false
	case *ecdsa.PublicKey:
		name := ""
		if k.Curve != nil && k.Curve.Params() != nil {
			name = k.Curve.Params().Name
			bits = k.Curve.Params().BitSize
		}
		if name == "" {
			name = "EC"
		}
		return "ECDSA", name, bits, false
	case ed25519.PublicKey:
		return "Ed25519", "Ed25519", 256, false
	case *mldsa.PublicKey:
		return "ML-DSA", k.Parameters().String(), 0, true
	default:
		return fmt.Sprintf("%T", pub), "", 0, false
	}
}

// familyOf follows the certificate's own public key, because that is the key
// a peer uses. The issuer's signature is graded on the issuer's certificate.
// pq-hybrid is kept for a composite signature, whose single algorithm name
// pairs ML-DSA with a classical algorithm. An ML-DSA key signed by an
// elliptic CA is pq-pure; an elliptic key signed by an ML-DSA CA is elliptic.
func familyOf(alg, curve string, keyPQ bool, sig string) string {
	us := strings.ToUpper(sig)
	ua := strings.ToUpper(alg)
	if pqName(sig) && classicalName(strings.NewReplacer("ML-DSA", "", "MLDSA", "", "SLH-DSA", "").Replace(us)) {
		return "pq-hybrid"
	}
	if keyPQ || pqName(alg) {
		return "pq-pure"
	}
	if strings.Contains(us, "SHA1") || strings.Contains(us, "MD5") {
		return "old"
	}
	if (ua == "DSA" || strings.HasPrefix(us, "DSA")) && !pqName(sig) {
		return "old"
	}
	if strings.Contains(ua, "RSA") {
		return "rsa"
	}
	if curve != "" || strings.Contains(ua, "EC") || strings.Contains(ua, "ED25519") {
		return "elliptic"
	}
	return "old"
}

func pqName(s string) bool {
	u := strings.ToUpper(s)
	return strings.Contains(u, "ML-DSA") || strings.Contains(u, "MLDSA") || strings.Contains(u, "SLH-DSA") || strings.Contains(u, "SLHDSA")
}

func classicalName(u string) bool {
	return strings.Contains(u, "ECDSA") || strings.Contains(u, "ED25519") || strings.Contains(u, "ED448") || strings.Contains(u, "RSA")
}

func days(a, b time.Time) int {
	d := int(b.Sub(a).Hours() / 24)
	return d
}

func fingerprint(b []byte) string {
	sum := sha256.Sum256(b)
	h := hex.EncodeToString(sum[:])
	var parts []string
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

func keyUsage(k x509.KeyUsage) []string {
	pairs := []struct {
		bit x509.KeyUsage
		s   string
	}{
		{x509.KeyUsageDigitalSignature, "digitalSignature"},
		{x509.KeyUsageContentCommitment, "contentCommitment"},
		{x509.KeyUsageKeyEncipherment, "keyEncipherment"},
		{x509.KeyUsageDataEncipherment, "dataEncipherment"},
		{x509.KeyUsageKeyAgreement, "keyAgreement"},
		{x509.KeyUsageCertSign, "keyCertSign"},
		{x509.KeyUsageCRLSign, "cRLSign"},
		{x509.KeyUsageEncipherOnly, "encipherOnly"},
		{x509.KeyUsageDecipherOnly, "decipherOnly"},
	}
	var out []string
	for _, p := range pairs {
		if k&p.bit != 0 {
			out = append(out, p.s)
		}
	}
	return out
}

func extKeyUsage(in []x509.ExtKeyUsage) []string {
	names := map[x509.ExtKeyUsage]string{
		x509.ExtKeyUsageAny:                            "any",
		x509.ExtKeyUsageServerAuth:                     "serverAuth",
		x509.ExtKeyUsageClientAuth:                     "clientAuth",
		x509.ExtKeyUsageCodeSigning:                    "codeSigning",
		x509.ExtKeyUsageEmailProtection:                "emailProtection",
		x509.ExtKeyUsageIPSECEndSystem:                 "ipsecEndSystem",
		x509.ExtKeyUsageIPSECTunnel:                    "ipsecTunnel",
		x509.ExtKeyUsageIPSECUser:                      "ipsecUser",
		x509.ExtKeyUsageTimeStamping:                   "timeStamping",
		x509.ExtKeyUsageOCSPSigning:                    "ocspSigning",
		x509.ExtKeyUsageMicrosoftServerGatedCrypto:     "msSGC",
		x509.ExtKeyUsageNetscapeServerGatedCrypto:      "nsSGC",
		x509.ExtKeyUsageMicrosoftCommercialCodeSigning: "msCommercialCodeSigning",
		x509.ExtKeyUsageMicrosoftKernelCodeSigning:     "msKernelCodeSigning",
	}
	var out []string
	for _, e := range in {
		if n, ok := names[e]; ok {
			out = append(out, n)
		} else {
			out = append(out, fmt.Sprintf("eku(%d)", e))
		}
	}
	return out
}

// HostForVerify returns a DNS name or IP to check, preferring a SAN.
func HostForVerify(cert *x509.Certificate) string {
	if cert.Subject.CommonName != "" && net.ParseIP(cert.Subject.CommonName) == nil {
		return strings.TrimPrefix(cert.Subject.CommonName, "*.")
	}
	if len(cert.DNSNames) > 0 {
		return strings.TrimPrefix(cert.DNSNames[0], "*.")
	}
	return ""
}
