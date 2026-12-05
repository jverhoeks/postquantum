// Package cloud reads AWS and Azure with their own CLIs.
// It is read-only. It does not print credentials.
package cloud

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/jverhoeks/postquantum/internal/model"
	"github.com/jverhoeks/postquantum/internal/score"
)

const capResources = 30

var secretRE = regexp.MustCompile(`(?i)(AKIA[0-9A-Z]{16}|aws_secret_access_key|SharedAccessKey|AccountKey|password|secret)\s*[:=]\s*\S+`)

// AWS inventories listeners and ACM certificates in the default region.
// A missing CLI or missing credentials becomes a note, not a crash.
func AWS(ctx context.Context) ([]model.CloudResource, []string) {
	if _, err := exec.LookPath("aws"); err != nil {
		return nil, []string{"AWS CLI is not installed. Install it with: brew install awscli. Then configure credentials. The capability list above does not need the CLI."}
	}
	var notes []string
	var out []model.CloudResource
	if _, err := run(ctx, "aws", "sts", "get-caller-identity"); err != nil {
		notes = append(notes, "AWS credentials are not usable in this shell. "+clip(err.Error(), 240))
		return out, notes
	}
	notes = append(notes, "Inventory is the default region only, and it stops at 30 encryption resources.")
	body, err := run(ctx, "aws", "elbv2", "describe-load-balancers")
	if err != nil {
		notes = append(notes, "elbv2 describe-load-balancers: "+clip(err.Error(), 200))
	} else {
		var lbs struct {
			LoadBalancers []struct {
				LoadBalancerArn  string
				LoadBalancerName string
				Scheme           string
			}
		}
		if err := json.Unmarshal(body, &lbs); err != nil {
			notes = append(notes, "elbv2: "+err.Error())
		}
		for _, lb := range lbs.LoadBalancers {
			if len(out) >= capResources {
				break
			}
			lbBody, err := run(ctx, "aws", "elbv2", "describe-listeners", "--load-balancer-arn", lb.LoadBalancerArn)
			if err != nil {
				notes = append(notes, lb.LoadBalancerName+": "+clip(err.Error(), 160))
				continue
			}
			var ls struct {
				Listeners []struct {
					Port      int
					Protocol  string
					SslPolicy string
				}
			}
			if err := json.Unmarshal(lbBody, &ls); err != nil {
				continue
			}
			for _, ln := range ls.Listeners {
				if len(out) >= capResources {
					break
				}
				p := strings.ToUpper(ln.Protocol)
				if p == "HTTP" || p == "TCP" || p == "UDP" || p == "TCP_UDP" {
					continue
				}
				name := fmt.Sprintf("%s:%d", lb.LoadBalancerName, ln.Port)
				sc := score.PolicyScore(name, "aws", lb.LoadBalancerArn, ln.SslPolicy, "", p)
				out = append(out, model.CloudResource{
					Provider: "aws", Kind: "elbv2-listener", ID: name,
					Attrs: map[string]string{"protocol": ln.Protocol, "ssl_policy": ln.SslPolicy, "scheme": lb.Scheme},
					Score: sc,
				})
			}
		}
	}
	if len(out) < capResources {
		out = append(out, acmCerts(ctx, capResources-len(out), &notes)...)
	}
	return out, notes
}

func acmCerts(ctx context.Context, limit int, notes *[]string) []model.CloudResource {
	body, err := run(ctx, "aws", "acm", "list-certificates", "--certificate-statuses", "ISSUED")
	if err != nil {
		*notes = append(*notes, "acm list-certificates: "+clip(err.Error(), 200))
		return nil
	}
	var list struct {
		CertificateSummaryList []struct {
			CertificateArn string
			DomainName     string
		}
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil
	}
	var out []model.CloudResource
	for _, c := range list.CertificateSummaryList {
		if len(out) >= limit {
			break
		}
		desc, err := run(ctx, "aws", "acm", "describe-certificate", "--certificate-arn", c.CertificateArn)
		if err != nil {
			continue
		}
		var wrap struct {
			Certificate struct {
				KeyAlgorithm string
				Type         string
				NotAfter     string
			}
		}
		if err := json.Unmarshal(desc, &wrap); err != nil {
			continue
		}
		var sc model.Score
		if wrap.Certificate.KeyAlgorithm == "" {
			sc = score.Finish(c.DomainName, "aws", c.CertificateArn, "elliptic", 40, false, []string{"elliptic"}, []string{"ACM did not report a key algorithm."}, nil)
		} else {
			sc = score.PolicyScore(c.DomainName, "aws", c.CertificateArn, "", wrap.Certificate.KeyAlgorithm, "")
		}
		if wrap.Certificate.Type == "AMAZON_ISSUED" {
			sc.Reasons = append(sc.Reasons, "ACM public certificates are not ML-DSA. Type is AMAZON_ISSUED.")
		}
		out = append(out, model.CloudResource{
			Provider: "aws", Kind: "acm-certificate", ID: c.DomainName,
			Attrs: map[string]string{"key_algorithm": wrap.Certificate.KeyAlgorithm, "type": wrap.Certificate.Type, "not_after": wrap.Certificate.NotAfter},
			Score: sc,
		})
	}
	return out
}

// Azure inventories a few TLS settings. A missing CLI is a note.
func Azure(ctx context.Context) ([]model.CloudResource, []string) {
	if _, err := exec.LookPath("az"); err != nil {
		return nil, []string{"Azure CLI (az) is not installed. Install it with: brew install azure-cli. Then run: az login. The capability list does not need the CLI."}
	}
	var notes []string
	if _, err := run(ctx, "az", "account", "show", "-o", "json"); err != nil {
		notes = append(notes, "az account show failed. Run az login. "+clip(err.Error(), 200))
		return nil, notes
	}
	notes = append(notes, "Inventory stops at 30 resources in the current subscription.")
	var out []model.CloudResource
	out = append(out, azQuery(ctx, &notes, "webapp", []string{"webapp", "list", "--query", "[].{name:name,tls:siteConfig.minTlsVersion,https:httpsOnly}", "-o", "json"}, "minTls")...)
	if len(out) < capResources {
		out = append(out, azQuery(ctx, &notes, "storage", []string{"storage", "account", "list", "--query", "[].{name:name,tls:minimumTlsVersion,https:enableHttpsTrafficOnly}", "-o", "json"}, "tls")...)
	}
	if len(out) < capResources {
		out = append(out, azQuery(ctx, &notes, "postgres", []string{"postgres", "flexible-server", "list", "--query", "[].{name:name,version:version}", "-o", "json"}, "")...)
	}
	if len(out) > capResources {
		out = out[:capResources]
	}
	return out, notes
}

func azQuery(ctx context.Context, notes *[]string, kind string, args []string, tlsField string) []model.CloudResource {
	body, err := run(ctx, "az", args...)
	if err != nil {
		*notes = append(*notes, "az "+kind+": "+clip(err.Error(), 180))
		return nil
	}
	var rows []map[string]any
	if err := json.Unmarshal(body, &rows); err != nil {
		*notes = append(*notes, "az "+kind+" json: "+err.Error())
		return nil
	}
	var out []model.CloudResource
	for _, row := range rows {
		name, _ := row["name"].(string)
		attrs := map[string]string{}
		for k, v := range row {
			attrs[k] = fmt.Sprint(v)
		}
		var sc model.Score
		tlsVal := attrs[tlsField]
		if tlsField == "" || tlsVal == "" || tlsVal == "<nil>" {
			sc = score.Finish(name, "azure", kind, "elliptic", 40, false, []string{"elliptic"}, []string{"No minimum TLS version was returned for this " + kind + "."}, []string{"Set the minimum to 1.2 where the resource allows it."})
		} else {
			sc = score.MinTLSScore(name, "azure", kind, tlsVal)
		}
		out = append(out, model.CloudResource{Provider: "azure", Kind: kind, ID: name, Attrs: attrs, Score: sc})
		if len(out) >= capResources {
			break
		}
	}
	return out
}

func run(ctx context.Context, name string, args ...string) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		return nil, fmt.Errorf("%s", redact(strings.TrimSpace(stderr.String())))
	}
	return stdout.Bytes(), nil
}

func redact(s string) string {
	s = secretRE.ReplaceAllString(s, "$1=[redacted]")
	return s
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}
