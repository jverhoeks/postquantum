package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"syscall"
	"time"

	"github.com/jverhoeks/postquantum/internal/certinfo"
	"github.com/jverhoeks/postquantum/internal/model"
)

func dialTLS(ctx context.Context, t Target, timeout time.Duration, bundle string) (model.Handshake, error) {
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config:    tlsConfig(t, bundle),
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := d.DialContext(cctx, "tcp", net.JoinHostPort(t.Host, strconv.Itoa(t.Port)))
	if err != nil {
		return baseHandshake(t), err
	}
	defer conn.Close()
	cs := conn.(*tls.Conn).ConnectionState()
	return handshakeFromState(ctx, t, cs, bundle)
}

func tlsConfig(t Target, bundle string) *tls.Config {
	cfg := &tls.Config{
		ServerName:         t.SNI,
		InsecureSkipVerify: true, // verified separately so a name mismatch still yields the chain
		MinVersion:         tls.VersionTLS12,
	}
	if bundle != "" {
		if pool := loadBundle(bundle); pool != nil {
			cfg.RootCAs = pool
		}
	}
	return cfg
}

func handshakeFromState(ctx context.Context, t Target, cs tls.ConnectionState, bundle string) (model.Handshake, error) {
	h := baseHandshake(t)
	h.Protocol = tls.VersionName(cs.Version)
	h.Cipher = tls.CipherSuiteName(cs.CipherSuite)
	h.Group = cs.CurveID.String()
	certs := append([]*x509.Certificate{}, cs.PeerCertificates...)
	fetched, more := fetchAIA(ctx, certs)
	h.Fetched = fetched
	certs = append(certs, more...)
	h.Certs = records(certs, t.Display)
	h.VerifyOK, h.VerifyError, h.HostnameOK, h.Anchor, h.PublicWeb = verifyChain(certs, t, bundle)
	return h, nil
}

func baseHandshake(t Target) model.Handshake {
	return model.Handshake{
		Target: t.Display,
		Host:   t.Host,
		Port:   t.Port,
		Mode:   t.Mode,
	}
}

func records(certs []*x509.Certificate, source string) []model.CertRecord {
	now := time.Now()
	var out []model.CertRecord
	for i, c := range certs {
		role := "intermediate"
		if i == 0 {
			role = "leaf"
		}
		if c.CheckSignatureFrom(c) == nil && (c.IsCA || i == len(certs)-1) {
			role = "root"
		}
		out = append(out, certinfo.From(c, source, role, i, now))
	}
	return out
}

// verifyChain checks the chain against the system roots first. Only that
// result counts as public. A chain that only verifies with --bundle is a
// private PKI: ok is true and public is false.
func verifyChain(certs []*x509.Certificate, t Target, bundle string) (ok bool, verr string, hostOK bool, anchor string, public bool) {
	if len(certs) == 0 {
		return false, "no certificate", false, "", false
	}
	name := t.SNI
	if name == "" {
		name = t.Host
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	system, _ := x509.SystemCertPool()
	if system == nil {
		system = x509.NewCertPool()
	}
	ok, verr, hostOK, anchor = verifyWith(certs[0], system, inter, name)
	if ok {
		return ok, verr, hostOK, anchor, true
	}
	if pool := loadBundle(bundle); pool != nil {
		if bok, _, bhost, banchor := verifyWith(certs[0], pool, inter, name); bok {
			return true, "", bhost, banchor, false
		}
	}
	return false, verr, false, "", false
}

// verifyWith verifies with the name, then without it so a name mismatch
// still reports the anchor.
func verifyWith(leaf *x509.Certificate, roots, inter *x509.CertPool, name string) (ok bool, verr string, hostOK bool, anchor string) {
	opts := x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: name}
	chains, err := leaf.Verify(opts)
	hostOK = err == nil
	if err != nil {
		opts.DNSName = ""
		chains, err = leaf.Verify(opts)
		if err != nil {
			return false, err.Error(), false, ""
		}
	}
	if len(chains) > 0 && len(chains[0]) > 0 {
		anchor = chains[0][len(chains[0])-1].Subject.String()
	}
	return true, "", hostOK, anchor
}

func loadBundle(path string) *x509.CertPool {
	if path == "" {
		return nil
	}
	b, err := readFileLimited(path)
	if err != nil {
		return nil
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(b) {
		return nil
	}
	return p
}

func fetchAIA(ctx context.Context, have []*x509.Certificate) (urls []string, extra []*x509.Certificate) {
	if len(have) == 0 {
		return nil, nil
	}
	seen := map[string]bool{}
	for _, c := range have {
		seen[string(c.Raw)] = true
	}
	pending := append([]*x509.Certificate{}, have...)
	fetches := 0
	for hop := 0; hop < 3 && len(pending) > 0; hop++ {
		var next []*x509.Certificate
		for _, c := range pending {
			if issuerPresent(c, append(have, extra...)) {
				continue
			}
			for _, raw := range c.IssuingCertificateURL {
				u, err := url.Parse(raw)
				if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
					continue
				}
				if fetches >= maxAIAFetches {
					break
				}
				fetches++
				got, err := httpCerts(ctx, raw)
				urls = append(urls, raw)
				if err != nil {
					continue
				}
				for _, g := range got {
					if seen[string(g.Raw)] {
						continue
					}
					seen[string(g.Raw)] = true
					extra = append(extra, g)
					next = append(next, g)
				}
			}
		}
		pending = next
	}
	return urls, extra
}

func issuerPresent(c *x509.Certificate, pool []*x509.Certificate) bool {
	if c.CheckSignatureFrom(c) == nil {
		return true
	}
	for _, p := range pool {
		if p == c {
			continue
		}
		if c.CheckSignatureFrom(p) == nil {
			return true
		}
	}
	return false
}

func httpCerts(ctx context.Context, rawURL string) ([]*x509.Certificate, error) {
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := aiaClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("aia %s: %s", rawURL, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024+1))
	if err != nil {
		return nil, err
	}
	if len(body) > 512*1024 {
		return nil, fmt.Errorf("aia response larger than 512KiB")
	}
	return certinfo.ParsePEM(body)
}

// maxAIAFetches caps the issuer downloads one handshake can trigger.
const maxAIAFetches = 6

// aiaClient fetches issuer certificates named by a remote certificate. The
// URL comes from the peer, so the client refuses loopback, link-local
// (cloud metadata), private, and unspecified addresses at dial time, which
// also covers redirects and DNS answers. PQCHECK_AIA_PRIVATE=1 allows
// private ranges for an internal PKI.
var aiaClient = &http.Client{
	Timeout: 8 * time.Second,
	Transport: &http.Transport{
		Proxy:               nil,
		DialContext:         (&net.Dialer{Timeout: 5 * time.Second, Control: aiaDialControl}).DialContext,
		TLSHandshakeTimeout: 5 * time.Second,
		MaxIdleConns:        2,
	},
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return fmt.Errorf("aia: too many redirects")
		}
		if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
			return fmt.Errorf("aia: redirect to %s refused", req.URL.Scheme)
		}
		return nil
	},
}

func aiaDialControl(network, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("aia: %q is not an IP address", host)
	}
	if !aiaAllowed(ip.Unmap(), os.Getenv("PQCHECK_AIA_PRIVATE") == "1") {
		return fmt.Errorf("aia: refusing to fetch from %s", ip)
	}
	return nil
}

func aiaAllowed(ip netip.Addr, allowPrivate bool) bool {
	switch {
	case !ip.IsValid(), ip.IsUnspecified(), ip.IsLoopback(), ip.IsLinkLocalUnicast(),
		ip.IsLinkLocalMulticast(), ip.IsMulticast(), ip.IsInterfaceLocalMulticast():
		return false
	case ip.IsPrivate() || cgnat.Contains(ip):
		return allowPrivate
	}
	return true
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func readFileLimited(path string) ([]byte, error) {
	// Local helper kept here to avoid an import cycle with scan.
	return readUpTo(path, 8<<20)
}
