package probe

import (
	"context"
	"crypto/tls"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/jverhoeks/postquantum/internal/model"
)

// pqGroups are the TLS 1.3 post-quantum groups asked for one at a time.
// The negotiated session still decides the score. This list shows what a
// client that offers only that group would get. ID 0 means Go's TLS has
// no such group and the try needs openssl.
var pqGroups = []struct {
	Name, Family string
	ID           tls.CurveID
}{
	{"X25519MLKEM768", "pq-hybrid", tls.X25519MLKEM768},
	{"SecP256r1MLKEM768", "pq-hybrid", tls.SecP256r1MLKEM768},
	{"SecP384r1MLKEM1024", "pq-hybrid", tls.SecP384r1MLKEM1024},
	{"MLKEM768", "pq-pure", 0},
	{"MLKEM1024", "pq-pure", tls.MLKEM1024},
}

// groupTries asks for each post-quantum group alone. A group counts only
// when the TLS 1.3 handshake completed on exactly that group.
func groupTries(ctx context.Context, t Target, opt Options) []model.GroupTry {
	each := min(opt.Timeout, 8*time.Second)
	bin, haveSSL := opensslPath(opt.OpenSSL)
	out := make([]model.GroupTry, len(pqGroups))
	var wg sync.WaitGroup
	for i, g := range pqGroups {
		wg.Add(1)
		go func() {
			defer wg.Done()
			item := model.GroupTry{Name: g.Name, Family: g.Family}
			switch {
			case g.ID != 0 && !opt.viaOpenSSL:
				cfg := tlsConfig(t, "")
				cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
				cfg.CurvePreferences = []tls.CurveID{g.ID}
				cs, err := handshake(ctx, t, each, cfg)
				item.Accepted = err == nil && cs.CurveID == g.ID
				if !item.Accepted {
					item.Error = clip(fmt.Sprint(firstErr(err, "the server picked another group")), 160)
				}
			case haveSSL:
				item = opensslGroup(ctx, t, bin, g.Name, g.Family, each)
			default:
				item.Error = "Go's TLS has no " + g.Name + ". Install OpenSSL 3.5 or later to try it."
			}
			out[i] = item
		}()
	}
	wg.Wait()
	return out
}

// opensslGroup is one group try with openssl s_client.
func opensslGroup(ctx context.Context, t Target, bin, name, family string, each time.Duration) model.GroupTry {
	item := model.GroupTry{Name: name, Family: family}
	stdout, stderr, err := runOpenSSL(ctx, bin, connectArgs(t, "-tls1_3", "-groups", name), each)
	if opensslMissing(err) {
		item.Error = "openssl is not installed"
		return item
	}
	res := ParseOpenSSL(stdout, stderr)
	item.Accepted = res.Accepted && strings.Contains(res.Protocol, "1.3") && strings.EqualFold(res.Group, name)
	if !item.Accepted {
		item.Error = clip(firstNonEmpty(stderr, stdout), 160)
	}
	return item
}

func firstErr(err error, otherwise string) any {
	if err != nil {
		return err
	}
	return otherwise
}

func acceptedGroups(tries []model.GroupTry) []string {
	var out []string
	for _, g := range tries {
		if g.Accepted {
			out = append(out, g.Name)
		}
	}
	return out
}
