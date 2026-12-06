package probe

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/jverhoeks/postquantum/internal/model"
)

// pqGroups are the TLS 1.3 post-quantum groups asked for one at a time.
// The negotiated session still decides the score. This list shows what a
// client that offers only that group would get.
var pqGroups = []struct{ Name, Family string }{
	{"X25519MLKEM768", "pq-hybrid"},
	{"SecP256r1MLKEM768", "pq-hybrid"},
	{"SecP384r1MLKEM1024", "pq-hybrid"},
	{"MLKEM768", "pq-pure"},
	{"MLKEM1024", "pq-pure"},
}

// groupTries asks for each post-quantum group alone. A group counts only
// when the handshake completed with a real cipher on TLS 1.3 and openssl
// reports that exact group, the same strictness as the legacy tries.
func groupTries(ctx context.Context, t Target, opt Options) []model.GroupTry {
	bin := Bin(opt.OpenSSL)
	each := opt.Timeout
	if each > 8*time.Second {
		each = 8 * time.Second
	}
	out := make([]model.GroupTry, len(pqGroups))
	var wg sync.WaitGroup
	for i, g := range pqGroups {
		wg.Add(1)
		go func() {
			defer wg.Done()
			item := model.GroupTry{Name: g.Name, Family: g.Family}
			args := connectArgs(t, "-tls1_3", "-groups", g.Name)
			stdout, stderr, err := runOpenSSL(ctx, bin, args, each)
			if opensslMissing(err) {
				item.Error = "openssl is not installed"
				out[i] = item
				return
			}
			res := ParseOpenSSL(stdout, stderr)
			item.Accepted = res.Accepted && strings.Contains(res.Protocol, "1.3") && strings.EqualFold(res.Group, g.Name)
			if !item.Accepted {
				item.Error = clip(firstNonEmpty(stderr, stdout), 160)
			}
			out[i] = item
		}()
	}
	wg.Wait()
	return out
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
