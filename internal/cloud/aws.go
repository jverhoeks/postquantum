package cloud

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"

	"github.com/jverhoeks/postquantum/internal/model"
	"github.com/jverhoeks/postquantum/internal/score"
)

// capPerKind stops one service from flooding the report.
const capPerKind = 100

// workers bounds parallel aws CLI calls.
const workers = 6

var lookPath = exec.LookPath

// AWSOptions picks the region and profile. Empty values fall back to the
// environment and the AWS CLI configuration.
type AWSOptions struct {
	Region   string
	Profile  string
	Services []string // empty means every service
}

type awsCtx struct {
	region  string
	profile string
}

// call runs one read-only aws CLI command in the selected region.
func (a awsCtx) call(ctx context.Context, args ...string) ([]byte, error) {
	full := append([]string{}, args...)
	full = append(full, "--region", a.region, "--output", "json")
	if a.profile != "" {
		full = append(full, "--profile", a.profile)
	}
	return run(ctx, "aws", full...)
}

type collector struct {
	name    string   // shown in notes and accepted by --services
	aliases []string // other names accepted by --services
	fn      func(ctx context.Context, a awsCtx) ([]model.CloudResource, []string)
}

func collectors() []collector {
	return []collector{
		{"elbv2", []string{"alb", "nlb", "lb"}, elbv2Listeners},
		{"elb", []string{"clb", "classic"}, classicELB},
		{"acm", nil, acmCerts},
		{"acm-pca", []string{"pca", "privateca"}, privateCAs},
		{"kms", nil, kmsKeys},
		{"s3", nil, s3Buckets},
		{"cloudfront", []string{"cf"}, cloudFront},
		{"apigateway", []string{"apigw", "api"}, apiGateway},
		{"rds", []string{"aurora", "docdb", "documentdb"}, rdsClusters},
		{"vpn", nil, vpnConnections},
		{"transfer", []string{"sftp"}, transferServers},
		{"opensearch", []string{"es", "elasticsearch"}, openSearch},
	}
}

// AWSServices lists the names --services accepts.
func AWSServices() []string {
	var out []string
	for _, c := range collectors() {
		out = append(out, c.name)
	}
	return out
}

// AWS inventories the live resources in one region and grades each one.
// A missing CLI, missing credentials, or a denied call becomes a note.
func AWS(ctx context.Context, opt AWSOptions) ([]model.CloudResource, []string) {
	if _, err := lookPath("aws"); err != nil {
		return nil, []string{"AWS CLI is not installed. Install it with: brew install awscli. Then configure credentials. The capability list above does not need the CLI."}
	}
	a := awsCtx{profile: opt.Profile}
	region, from := resolveRegion(ctx, opt)
	if region == "" {
		return nil, []string{"No AWS region is set. Pass --region eu-west-1, set AWS_REGION, or run: aws configure set region <region>."}
	}
	a.region = region
	var notes []string
	if _, err := a.call(ctx, "sts", "get-caller-identity"); err != nil {
		notes = append(notes, "AWS credentials are not usable in this shell. "+clip(err.Error(), 240))
		return nil, notes
	}
	who := "Region " + region + " (" + from + ")"
	if opt.Profile != "" {
		who += ", profile " + opt.Profile
	}
	notes = append(notes, who+". CloudFront is global and is listed in every region. Each service stops at "+fmt.Sprint(capPerKind)+" resources.")

	var picked []collector
	for _, c := range collectors() {
		if wanted(c, opt.Services) {
			picked = append(picked, c)
		}
	}
	if len(picked) == 0 {
		return nil, append(notes, "No known service in --services. Known: "+strings.Join(AWSServices(), ", ")+".")
	}
	type result struct {
		res   []model.CloudResource
		notes []string
	}
	results := make([]result, len(picked))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for i, c := range picked {
		wg.Add(1)
		go func(i int, c collector) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if ctx.Err() != nil {
				return
			}
			r, n := c.fn(ctx, a)
			for j := range r {
				r[j].Provider = "aws"
				if r[j].Region == "" {
					r[j].Region = region
				}
			}
			results[i] = result{r, n}
		}(i, c)
	}
	wg.Wait()
	var out []model.CloudResource
	for _, r := range results {
		out = append(out, r.res...)
		notes = append(notes, r.notes...)
	}
	return out, notes
}

func wanted(c collector, list []string) bool {
	if len(list) == 0 {
		return true
	}
	for _, s := range list {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == c.name {
			return true
		}
		for _, al := range c.aliases {
			if s == al {
				return true
			}
		}
	}
	return false
}

// resolveRegion follows the AWS CLI order: flag, environment, profile config.
func resolveRegion(ctx context.Context, opt AWSOptions) (string, string) {
	if opt.Region != "" {
		return opt.Region, "from --region"
	}
	for _, k := range []string{"AWS_REGION", "AWS_DEFAULT_REGION"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v, "from " + k
		}
	}
	args := []string{"configure", "get", "region"}
	if opt.Profile != "" {
		args = append(args, "--profile", opt.Profile)
	}
	if b, err := run(ctx, "aws", args...); err == nil {
		if v := strings.TrimSpace(string(b)); v != "" {
			return v, "from the AWS CLI config"
		}
	}
	return "", ""
}

// errNote turns a CLI error into one short note for a service.
func errNote(service string, err error) string {
	m := err.Error()
	l := strings.ToLower(m)
	switch {
	case strings.Contains(l, "accessdenied") || strings.Contains(l, "unauthorizedoperation") || strings.Contains(l, "not authorized") || strings.Contains(l, "unauthorizedaccess"):
		return service + ": skipped, these credentials cannot read it (access denied)."
	case strings.Contains(l, "could not connect to the endpoint"):
		return service + ": skipped, the service has no endpoint in this region."
	case strings.Contains(l, "subscriptionrequired") || strings.Contains(l, "optinrequired"):
		return service + ": skipped, the service is not enabled for this account."
	}
	return service + ": " + clip(m, 200)
}

func capNote(service string, total int) string {
	return fmt.Sprintf("%s: %d found, the first %d are graded.", service, total, capPerKind)
}

// parallel runs fn over items with a bounded pool and keeps the input order.
// Items where fn reports false are dropped.
func parallel[T, R any](ctx context.Context, items []T, fn func(T) (R, bool)) []R {
	out := make([]R, len(items))
	keep := make([]bool, len(items))
	var wg sync.WaitGroup
	sem := make(chan struct{}, workers)
	for i, it := range items {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, it T) {
			defer wg.Done()
			defer func() { <-sem }()
			out[i], keep[i] = fn(it)
		}(i, it)
	}
	wg.Wait()
	var res []R
	for i := range out {
		if keep[i] {
			res = append(res, out[i])
		}
	}
	return res
}

func limit[T any](service string, items []T, notes *[]string) []T {
	if len(items) > capPerKind {
		*notes = append(*notes, capNote(service, len(items)))
		return items[:capPerKind]
	}
	return items
}

func elbv2Listeners(ctx context.Context, a awsCtx) ([]model.CloudResource, []string) {
	var notes []string
	body, err := a.call(ctx, "elbv2", "describe-load-balancers")
	if err != nil {
		return nil, []string{errNote("elbv2", err)}
	}
	var lbs struct {
		LoadBalancers []struct {
			LoadBalancerArn  string
			LoadBalancerName string
			Scheme           string
			Type             string
		}
	}
	if err := json.Unmarshal(body, &lbs); err != nil {
		return nil, []string{"elbv2: " + err.Error()}
	}
	type lb = struct {
		LoadBalancerArn  string
		LoadBalancerName string
		Scheme           string
		Type             string
	}
	items := limit("elbv2", lbs.LoadBalancers, &notes)
	var mu sync.Mutex
	per := parallel(ctx, items, func(l lb) ([]model.CloudResource, bool) {
		b, err := a.call(ctx, "elbv2", "describe-listeners", "--load-balancer-arn", l.LoadBalancerArn)
		if err != nil {
			mu.Lock()
			notes = append(notes, errNote("elbv2 "+l.LoadBalancerName, err))
			mu.Unlock()
			return nil, false
		}
		var ls struct {
			Listeners []struct {
				Port      int
				Protocol  string
				SslPolicy string
			}
		}
		if err := json.Unmarshal(b, &ls); err != nil {
			return nil, false
		}
		var out []model.CloudResource
		for _, ln := range ls.Listeners {
			p := strings.ToUpper(ln.Protocol)
			if p != "HTTPS" && p != "TLS" {
				continue
			}
			name := fmt.Sprintf("%s:%d", l.LoadBalancerName, ln.Port)
			sc := score.PolicyScore(name, "aws", l.LoadBalancerArn, ln.SslPolicy, "", p)
			out = append(out, model.CloudResource{
				Kind: "elbv2-listener", ID: name,
				Attrs: map[string]string{"protocol": ln.Protocol, "ssl_policy": ln.SslPolicy, "scheme": l.Scheme, "type": l.Type},
				Score: sc,
			})
		}
		return out, len(out) > 0
	})
	var out []model.CloudResource
	for _, p := range per {
		out = append(out, p...)
	}
	return out, notes
}

func classicELB(ctx context.Context, a awsCtx) ([]model.CloudResource, []string) {
	body, err := a.call(ctx, "elb", "describe-load-balancers")
	if err != nil {
		return nil, []string{errNote("elb", err)}
	}
	var lbs struct {
		LoadBalancerDescriptions []struct {
			LoadBalancerName     string
			Scheme               string
			ListenerDescriptions []struct {
				Listener struct {
					Protocol         string
					LoadBalancerPort int
				}
			}
		}
	}
	if err := json.Unmarshal(body, &lbs); err != nil {
		return nil, []string{"elb: " + err.Error()}
	}
	var notes []string
	var out []model.CloudResource
	for _, lb := range lbs.LoadBalancerDescriptions {
		for _, ld := range lb.ListenerDescriptions {
			p := strings.ToUpper(ld.Listener.Protocol)
			if p != "HTTPS" && p != "SSL" {
				continue
			}
			name := fmt.Sprintf("%s:%d", lb.LoadBalancerName, ld.Listener.LoadBalancerPort)
			sc := score.Finish(name, "aws", "classic load balancer", "old", 15, true, []string{"old"},
				[]string{"A Classic Load Balancer has no TLS 1.3 and no post-quantum policy."},
				[]string{"Move this listener to an application or network load balancer with ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09."})
			out = append(out, model.CloudResource{Kind: "elb-listener", ID: name,
				Attrs: map[string]string{"protocol": ld.Listener.Protocol, "scheme": lb.Scheme}, Score: sc})
		}
	}
	return limit("elb", out, &notes), notes
}

func acmCerts(ctx context.Context, a awsCtx) ([]model.CloudResource, []string) {
	body, err := a.call(ctx, "acm", "list-certificates", "--certificate-statuses", "ISSUED")
	if err != nil {
		return nil, []string{errNote("acm", err)}
	}
	type summary = struct {
		CertificateArn string
		DomainName     string
	}
	var list struct{ CertificateSummaryList []summary }
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, []string{"acm: " + err.Error()}
	}
	var notes []string
	items := limit("acm", list.CertificateSummaryList, &notes)
	out := parallel(ctx, items, func(c summary) (model.CloudResource, bool) {
		desc, err := a.call(ctx, "acm", "describe-certificate", "--certificate-arn", c.CertificateArn)
		if err != nil {
			return model.CloudResource{}, false
		}
		var wrap struct {
			Certificate struct {
				KeyAlgorithm string
				Type         string
				NotAfter     json.RawMessage
				InUseBy      []string
			}
		}
		if err := json.Unmarshal(desc, &wrap); err != nil {
			return model.CloudResource{}, false
		}
		cert := wrap.Certificate
		var sc model.Score
		if cert.KeyAlgorithm == "" {
			sc = score.Finish(c.DomainName, "aws", c.CertificateArn, "elliptic", 40, false, []string{"elliptic"}, []string{"ACM did not report a key algorithm."}, nil)
		} else {
			sc = score.PolicyScore(c.DomainName, "aws", c.CertificateArn, "", cert.KeyAlgorithm, "")
		}
		if cert.Type == "AMAZON_ISSUED" {
			sc.Reasons = append(sc.Reasons, "ACM public certificates are not ML-DSA. Type is AMAZON_ISSUED.")
		}
		return model.CloudResource{Kind: "acm-certificate", ID: c.DomainName,
			Attrs: map[string]string{"key_algorithm": cert.KeyAlgorithm, "type": cert.Type,
				"not_after": strings.Trim(string(cert.NotAfter), `"`), "in_use": fmt.Sprint(len(cert.InUseBy))},
			Score: sc}, true
	})
	notes = append(notes, missed("acm", len(items)-len(out))...)
	return out, notes
}

// missed is a note for resources whose describe call failed.
func missed(service string, n int) []string {
	if n <= 0 {
		return nil
	}
	return []string{fmt.Sprintf("%s: %d resources could not be described and are not graded.", service, n)}
}

func privateCAs(ctx context.Context, a awsCtx) ([]model.CloudResource, []string) {
	body, err := a.call(ctx, "acm-pca", "list-certificate-authorities")
	if err != nil {
		return nil, []string{errNote("acm-pca", err)}
	}
	var list struct {
		CertificateAuthorities []struct {
			Arn                               string
			Status                            string
			Type                              string
			CertificateAuthorityConfiguration struct {
				KeyAlgorithm     string
				SigningAlgorithm string
				Subject          struct{ CommonName string }
			}
		}
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, []string{"acm-pca: " + err.Error()}
	}
	var notes []string
	var out []model.CloudResource
	for _, ca := range list.CertificateAuthorities {
		if ca.Status == "DELETED" {
			continue
		}
		cfg := ca.CertificateAuthorityConfiguration
		name := cfg.Subject.CommonName
		if name == "" {
			name = lastPart(ca.Arn)
		}
		var sc model.Score
		if cfg.KeyAlgorithm == "" {
			sc = score.Finish(name, "aws", ca.Arn, "elliptic", 40, false, []string{"elliptic"},
				[]string{"Private CA did not report a key algorithm."}, nil)
		} else {
			sc = score.PolicyScore(name, "aws", ca.Arn, "", cfg.KeyAlgorithm, "")
		}
		if !strings.Contains(strings.ToUpper(cfg.KeyAlgorithm), "ML_DSA") {
			sc.Actions = append(sc.Actions, "A CA key cannot change. Create a new private CA with key algorithm ML_DSA_65 or ML_DSA_87 beside this one and move issuance over.")
		}
		out = append(out, model.CloudResource{Kind: "acm-pca", ID: name,
			Attrs: map[string]string{"key_algorithm": cfg.KeyAlgorithm, "signing_algorithm": cfg.SigningAlgorithm, "status": ca.Status, "type": ca.Type},
			Score: sc})
	}
	return limit("acm-pca", out, &notes), notes
}

func kmsKeys(ctx context.Context, a awsCtx) ([]model.CloudResource, []string) {
	body, err := a.call(ctx, "kms", "list-keys")
	if err != nil {
		return nil, []string{errNote("kms", err)}
	}
	type key = struct{ KeyId, KeyArn string }
	var list struct{ Keys []key }
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, []string{"kms: " + err.Error()}
	}
	alias := map[string]string{}
	awsManaged := map[string]bool{}
	if ab, err := a.call(ctx, "kms", "list-aliases"); err == nil {
		var al struct {
			Aliases []struct{ AliasName, TargetKeyId string }
		}
		if json.Unmarshal(ab, &al) == nil {
			for _, x := range al.Aliases {
				if x.TargetKeyId == "" {
					continue
				}
				if strings.HasPrefix(x.AliasName, "alias/aws/") {
					awsManaged[x.TargetKeyId] = true
					continue
				}
				if alias[x.TargetKeyId] == "" {
					alias[x.TargetKeyId] = x.AliasName
				}
			}
		}
	}
	var keys []key
	for _, k := range list.Keys {
		if !awsManaged[k.KeyId] {
			keys = append(keys, k)
		}
	}
	var notes []string
	keys = limit("kms", keys, &notes)
	var mu sync.Mutex
	skipped := 0
	out := parallel(ctx, keys, func(k key) (model.CloudResource, bool) {
		b, err := a.call(ctx, "kms", "describe-key", "--key-id", k.KeyId)
		if err != nil {
			return model.CloudResource{}, false
		}
		var d struct {
			KeyMetadata struct {
				KeySpec    string
				KeyUsage   string
				KeyManager string
				KeyState   string
			}
		}
		if json.Unmarshal(b, &d) != nil {
			return model.CloudResource{}, false
		}
		m := d.KeyMetadata
		spec := strings.ToUpper(m.KeySpec)
		if spec == "" || strings.HasPrefix(spec, "SYMMETRIC") || strings.HasPrefix(spec, "HMAC") || m.KeyState == "PendingDeletion" {
			mu.Lock()
			skipped++
			mu.Unlock()
			return model.CloudResource{}, false
		}
		name := alias[k.KeyId]
		if name == "" {
			name = k.KeyId
		}
		sc := score.PolicyScore(name, "aws", k.KeyArn, "", m.KeySpec, "")
		if !strings.HasPrefix(spec, "ML_DSA") && !strings.HasPrefix(spec, "ML_KEM") {
			sc.Actions = append(sc.Actions, "A KMS key spec cannot change. Create a new key with key spec ML_DSA_65 for signing and move callers to it.")
		}
		return model.CloudResource{Kind: "kms-key", ID: name,
			Attrs: map[string]string{"key_spec": m.KeySpec, "key_usage": m.KeyUsage, "key_manager": m.KeyManager, "state": m.KeyState},
			Score: sc}, true
	})
	notes = append(notes, missed("kms", len(keys)-len(out)-skipped)...)
	if skipped > 0 {
		notes = append(notes, fmt.Sprintf("kms: %d symmetric, HMAC, or pending-deletion keys are not graded. A quantum computer does not break AES-256.", skipped))
	}
	return out, notes
}

func s3Buckets(ctx context.Context, a awsCtx) ([]model.CloudResource, []string) {
	body, err := a.call(ctx, "s3api", "list-buckets", "--bucket-region", a.region)
	if err != nil {
		n := errNote("s3", err)
		if strings.Contains(strings.ToLower(err.Error()), "bucket-region") {
			n = "s3: this AWS CLI is too old for list-buckets --bucket-region. Update the AWS CLI."
		}
		return nil, []string{n}
	}
	type bucket = struct{ Name, BucketRegion string }
	var list struct{ Buckets []bucket }
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, []string{"s3: " + err.Error()}
	}
	var notes []string
	items := limit("s3", list.Buckets, &notes)
	var mu sync.Mutex
	denied := 0
	out := parallel(ctx, items, func(b bucket) (model.CloudResource, bool) {
		pol := ""
		pb, err := a.call(ctx, "s3api", "get-bucket-policy", "--bucket", b.Name)
		if err != nil {
			l := strings.ToLower(err.Error())
			if !strings.Contains(l, "nosuchbucketpolicy") {
				if strings.Contains(l, "accessdenied") {
					mu.Lock()
					denied++
					mu.Unlock()
				}
				return model.CloudResource{Kind: "s3-bucket", ID: b.Name,
					Attrs: map[string]string{"tls_enforced": "unknown"},
					Score: score.Finish(b.Name, "aws", "s3://"+b.Name, "elliptic", 40, false, []string{"elliptic"},
						[]string{"The bucket policy could not be read, so plain HTTP access is unknown.", s3Endpoint}, nil)}, true
			}
		} else {
			var w struct{ Policy string }
			if json.Unmarshal(pb, &w) == nil {
				pol = w.Policy
			}
		}
		tlsOnly, minTLS := s3PolicyTLS(pol)
		return model.CloudResource{Kind: "s3-bucket", ID: b.Name,
			Attrs: map[string]string{"tls_enforced": fmt.Sprint(tlsOnly), "min_tls": minTLS},
			Score: s3Score(b.Name, tlsOnly, minTLS)}, true
	})
	if denied > 0 {
		notes = append(notes, fmt.Sprintf("s3: %d bucket policies could not be read (access denied).", denied))
	}
	return out, notes
}

const s3Endpoint = "S3 endpoints negotiate hybrid X25519MLKEM768 when the client offers it. Multi-Region Access Points do not yet."

func s3Score(name string, tlsOnly bool, minTLS string) model.Score {
	if !tlsOnly {
		return score.Finish(name, "aws", "s3://"+name, "elliptic", 45, false, []string{"elliptic"},
			[]string{"The bucket policy does not deny plain HTTP. A request without TLS has no key exchange at all.", s3Endpoint},
			[]string{"Add a Deny statement for aws:SecureTransport = false, and s3:TlsVersion below 1.2."})
	}
	points := 80
	reasons := []string{"The bucket policy denies plain HTTP.", s3Endpoint}
	if minTLS != "" {
		reasons = append(reasons, "The policy denies TLS below "+minTLS+".")
		if minTLS >= "1.3" {
			points = 85
		}
	}
	return score.Finish(name, "aws", "s3://"+name, "pq-hybrid", points, false, []string{"pq-hybrid"}, reasons,
		[]string{"Use an SDK or CLI whose TLS library offers X25519MLKEM768, so clients actually negotiate it."})
}

// s3PolicyTLS reports whether a bucket policy denies plain HTTP, and the
// lowest TLS version it allows when it denies older ones.
func s3PolicyTLS(policy string) (bool, string) {
	if policy == "" {
		return false, ""
	}
	var doc struct {
		Statement json.RawMessage
	}
	if json.Unmarshal([]byte(policy), &doc) != nil {
		return false, ""
	}
	type stmt struct {
		Effect    string
		Condition map[string]map[string]any
	}
	var stmts []stmt
	if json.Unmarshal(doc.Statement, &stmts) != nil {
		var one stmt
		if json.Unmarshal(doc.Statement, &one) != nil {
			return false, ""
		}
		stmts = []stmt{one}
	}
	tlsOnly, minTLS := false, ""
	for _, s := range stmts {
		if !strings.EqualFold(s.Effect, "Deny") {
			continue
		}
		for op, kv := range s.Condition {
			for k, v := range kv {
				switch strings.ToLower(k) {
				case "aws:securetransport":
					if strings.EqualFold(op, "Bool") && anyValue(v, "false") {
						tlsOnly = true
					}
				case "s3:tlsversion":
					if strings.HasPrefix(strings.ToLower(op), "numericlessthan") {
						for _, x := range values(v) {
							if x > minTLS {
								minTLS = x
							}
						}
						// Denying old TLS also denies plain HTTP, which has no version.
					}
				}
			}
		}
	}
	return tlsOnly, minTLS
}

func values(v any) []string {
	switch t := v.(type) {
	case []any:
		var out []string
		for _, x := range t {
			out = append(out, fmt.Sprint(x))
		}
		sort.Strings(out)
		return out
	default:
		return []string{fmt.Sprint(t)}
	}
}

func anyValue(v any, want string) bool {
	for _, x := range values(v) {
		if strings.EqualFold(x, want) {
			return true
		}
	}
	return false
}

func cloudFront(ctx context.Context, a awsCtx) ([]model.CloudResource, []string) {
	body, err := a.call(ctx, "cloudfront", "list-distributions")
	if err != nil {
		return nil, []string{errNote("cloudfront", err)}
	}
	var list struct {
		DistributionList struct {
			Items []struct {
				Id                string
				DomainName        string
				Enabled           bool
				Aliases           struct{ Items []string }
				ViewerCertificate struct {
					MinimumProtocolVersion       string
					CloudFrontDefaultCertificate bool
				}
				Origins struct {
					Items []struct {
						Id                 string
						DomainName         string
						CustomOriginConfig *struct {
							OriginProtocolPolicy string
							OriginSslProtocols   struct{ Items []string }
						}
					}
				}
			}
		}
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, []string{"cloudfront: " + err.Error()}
	}
	var notes []string
	var out []model.CloudResource
	for _, d := range list.DistributionList.Items {
		name := d.DomainName
		if len(d.Aliases.Items) > 0 {
			name = d.Aliases.Items[0]
		}
		sc := CloudFrontScore(name, d.Id, d.ViewerCertificate.MinimumProtocolVersion, d.ViewerCertificate.CloudFrontDefaultCertificate)
		plain, old := 0, 0
		for _, o := range d.Origins.Items {
			if o.CustomOriginConfig == nil {
				continue
			}
			if strings.EqualFold(o.CustomOriginConfig.OriginProtocolPolicy, "http-only") {
				plain++
			}
			for _, p := range o.CustomOriginConfig.OriginSslProtocols.Items {
				if p == "SSLv3" || p == "TLSv1" || p == "TLSv1.1" {
					old++
					break
				}
			}
		}
		if plain > 0 {
			sc.Reasons = append(sc.Reasons, fmt.Sprintf("%d origin(s) use http-only, so the hop to the origin is not encrypted.", plain))
			sc.Actions = append(sc.Actions, "Set the origin protocol policy to https-only.")
			sc = score.Finish(sc.Name, sc.Kind, sc.Where, sc.Family, min(sc.Points, 40), sc.Alarm, sc.Labels, sc.Reasons, sc.Actions)
		}
		if old > 0 {
			sc.Reasons = append(sc.Reasons, fmt.Sprintf("%d origin(s) allow TLS older than 1.2 to the origin.", old))
			sc.Actions = append(sc.Actions, "Allow only TLSv1.2 in the origin SSL protocols.")
		}
		out = append(out, model.CloudResource{Kind: "cloudfront", ID: name, Region: "global",
			Attrs: map[string]string{"id": d.Id, "min_protocol": d.ViewerCertificate.MinimumProtocolVersion,
				"default_cert": fmt.Sprint(d.ViewerCertificate.CloudFrontDefaultCertificate), "enabled": fmt.Sprint(d.Enabled)},
			Score: sc})
	}
	return limit("cloudfront", out, &notes), notes
}

// CloudFrontScore grades a distribution the same way the Terraform check does.
func CloudFrontScore(name, where, minProto string, defaultCert bool) model.Score {
	notes := []string{
		"CloudFront viewer connections already prefer hybrid ML-KEM on every security policy. There is no PQ switch to turn on for that hop.",
		"CloudFront to the origin does not have post-quantum key exchange yet. AWS lists that hop as coming soon.",
		"The viewer certificate is a public ACM certificate. ACM issues RSA and ECDSA only, so an ML-DSA certificate cannot be attached here.",
	}
	if defaultCert {
		notes = append(notes, "The distribution uses the default *.cloudfront.net certificate, so CloudFront allows TLS 1.0 for viewers.")
	}
	if defaultCert {
		minProto = "TLSv1"
	}
	if minProto != "" {
		sc := score.MinTLSScore(name, "aws", where, minProto)
		sc.Reasons = append(sc.Reasons, notes...)
		return sc
	}
	return score.Finish(name, "aws", where, "elliptic", 70, false, []string{"elliptic"}, notes, nil)
}

func lastPart(arn string) string {
	if i := strings.LastIndexAny(arn, "/:"); i >= 0 && i+1 < len(arn) {
		return arn[i+1:]
	}
	return arn
}
