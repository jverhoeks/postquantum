package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
)

// maxMX caps how many mail exchangers one mx:// target expands to.
const maxMX = 10

// LookupMX is the resolver used by ExpandMX. Tests replace it.
var LookupMX = net.DefaultResolver.LookupMX

// ExpandMX turns mx://example.com into smtp://<exchanger>:25 targets,
// lowest preference first. A domain with no MX record falls back to the
// domain itself, as RFC 5321 section 5.1 does. A null MX (".") means the
// domain accepts no mail. ok is false for anything that is not mx://.
func ExpandMX(ctx context.Context, raw string) (targets []string, note string, ok bool, err error) {
	low := strings.ToLower(strings.TrimSpace(raw))
	if !strings.HasPrefix(low, "mx://") {
		return nil, "", false, nil
	}
	domain := strings.TrimSuffix(strings.TrimSpace(raw)[len("mx://"):], "/")
	if domain == "" || strings.HasPrefix(domain, "-") || strings.ContainsAny(domain, " \t/:@") {
		return nil, "", true, fmt.Errorf("mx:// needs a bare domain, such as mx://example.com")
	}
	recs, err := LookupMX(ctx, domain)
	var dnsErr *net.DNSError
	if err != nil && !(errors.As(err, &dnsErr) && dnsErr.IsNotFound) {
		return nil, "", true, fmt.Errorf("MX lookup for %s: %w", domain, err)
	}
	if len(recs) == 0 {
		return []string{"smtp://" + domain + ":25"}, domain + " has no MX record. Probing the domain itself on port 25, as a sending server would.", true, nil
	}
	sort.SliceStable(recs, func(i, j int) bool { return recs[i].Pref < recs[j].Pref })
	seen := map[string]bool{}
	var names []string
	for _, r := range recs {
		h := strings.TrimSuffix(strings.ToLower(r.Host), ".")
		if h == "" {
			return nil, domain + " publishes a null MX. It accepts no mail.", true, nil
		}
		if seen[h] || strings.HasPrefix(h, "-") {
			continue
		}
		seen[h] = true
		names = append(names, fmt.Sprintf("%s (%d)", h, r.Pref))
		targets = append(targets, "smtp://"+h+":25")
		if len(targets) == maxMX {
			break
		}
	}
	note = fmt.Sprintf("MX for %s: %s. Port 25 is often blocked on home and cloud networks.", domain, strings.Join(names, ", "))
	return targets, note, true, nil
}
