package cloud

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	acmtypes "github.com/aws/aws-sdk-go-v2/service/acm/types"
	"github.com/aws/aws-sdk-go-v2/service/acmpca"
	pcatypes "github.com/aws/aws-sdk-go-v2/service/acmpca/types"
	"github.com/aws/aws-sdk-go-v2/service/cloudfront"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudfront/types"
	elb "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancing"
	elbv2 "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"github.com/jverhoeks/postquantum/internal/model"
	"github.com/jverhoeks/postquantum/internal/score"
)

// capPerKind stops one service from flooding the report.
const capPerKind = 100

// workers bounds parallel describe calls inside one service.
const workers = 6

// serviceTimeout bounds one service, including its paging and retries.
const serviceTimeout = 3 * time.Minute

// AWSOptions picks the region and profile. Empty values fall back to the
// environment and the AWS config files.
type AWSOptions struct {
	Region   string
	Profile  string
	Services []string // empty means every service
}

type collector struct {
	name    string   // shown in notes and accepted by --services
	aliases []string // other names accepted by --services
	fn      func(ctx context.Context, c *awsClients) ([]model.CloudResource, []string)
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

// AWS inventories the live resources in one region with the AWS SDK and
// grades each one. Missing credentials or a denied call become a note.
func AWS(ctx context.Context, opt AWSOptions) ([]model.CloudResource, []string) {
	var picked []collector
	for _, c := range collectors() {
		if wanted(c, opt.Services) {
			picked = append(picked, c)
		}
	}
	if len(picked) == 0 {
		return nil, []string{"No known service in --services. Known: " + strings.Join(AWSServices(), ", ") + "."}
	}
	cl, from, err := newAWSClients(ctx, opt)
	if err != nil {
		return nil, []string{"The AWS configuration could not be loaded. " + clip(redact(err.Error()), 240)}
	}
	if cl.region == "" {
		return nil, []string{"No AWS region is set. Pass --region eu-west-1, set AWS_REGION, or set region in ~/.aws/config."}
	}
	region := cl.region
	idCtx, cancel := context.WithTimeout(ctx, time.Minute)
	_, err = cl.sts.GetCallerIdentity(idCtx, &sts.GetCallerIdentityInput{})
	cancel()
	if err != nil {
		return nil, []string{"AWS credentials are not usable in this shell. Log in with aws sso login, aws login, or set a profile. " + clip(redact(err.Error()), 240)}
	}
	who := "Region " + region + " (" + from + ")"
	if opt.Profile != "" {
		who += ", profile " + opt.Profile
	}
	notes := []string{who + ". CloudFront is global and is listed in every region. Each service stops at " + fmt.Sprint(capPerKind) + " resources."}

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
			sctx, cancel := context.WithTimeout(ctx, serviceTimeout)
			defer cancel()
			r, n := c.fn(sctx, cl)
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

func capNote(service string, total int) string {
	return fmt.Sprintf("%s: %d found, the first %d are graded.", service, total, capPerKind)
}

// missed is a note for resources whose describe call failed.
func missed(service string, n int) []string {
	if n <= 0 {
		return nil
	}
	return []string{fmt.Sprintf("%s: %d resources could not be described and are not graded.", service, n)}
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

type lbRef struct{ arn, name, scheme, typ string }

func elbv2Listeners(ctx context.Context, c *awsClients) ([]model.CloudResource, []string) {
	var lbs []lbRef
	p := elbv2.NewDescribeLoadBalancersPaginator(c.elbv2, &elbv2.DescribeLoadBalancersInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, []string{errNote("elbv2", err)}
		}
		for _, l := range page.LoadBalancers {
			lbs = append(lbs, lbRef{aws.ToString(l.LoadBalancerArn), aws.ToString(l.LoadBalancerName), string(l.Scheme), string(l.Type)})
		}
	}
	var notes []string
	lbs = limit("elbv2", lbs, &notes)
	var mu sync.Mutex
	per := parallel(ctx, lbs, func(l lbRef) ([]model.CloudResource, bool) {
		var out []model.CloudResource
		lp := elbv2.NewDescribeListenersPaginator(c.elbv2, &elbv2.DescribeListenersInput{LoadBalancerArn: aws.String(l.arn)})
		for lp.HasMorePages() {
			page, err := lp.NextPage(ctx)
			if err != nil {
				mu.Lock()
				notes = append(notes, errNote("elbv2 "+l.name, err))
				mu.Unlock()
				return out, len(out) > 0
			}
			for _, ln := range page.Listeners {
				proto := strings.ToUpper(string(ln.Protocol))
				if proto != "HTTPS" && proto != "TLS" {
					continue
				}
				name := fmt.Sprintf("%s:%d", l.name, aws.ToInt32(ln.Port))
				pol := aws.ToString(ln.SslPolicy)
				out = append(out, model.CloudResource{
					Kind: "elbv2-listener", ID: name,
					Attrs: map[string]string{"protocol": proto, "ssl_policy": pol, "scheme": l.scheme, "type": l.typ},
					Score: score.PolicyScore(name, "aws", l.arn, pol, "", proto),
				})
			}
		}
		return out, len(out) > 0
	})
	var out []model.CloudResource
	for _, p := range per {
		out = append(out, p...)
	}
	return out, notes
}

func classicELB(ctx context.Context, c *awsClients) ([]model.CloudResource, []string) {
	var notes []string
	var out []model.CloudResource
	p := elb.NewDescribeLoadBalancersPaginator(c.elb, &elb.DescribeLoadBalancersInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return out, []string{errNote("elb", err)}
		}
		for _, lb := range page.LoadBalancerDescriptions {
			for _, ld := range lb.ListenerDescriptions {
				if ld.Listener == nil {
					continue
				}
				proto := strings.ToUpper(aws.ToString(ld.Listener.Protocol))
				if proto != "HTTPS" && proto != "SSL" {
					continue
				}
				name := fmt.Sprintf("%s:%d", aws.ToString(lb.LoadBalancerName), ld.Listener.LoadBalancerPort)
				sc := score.Finish(name, "aws", "classic load balancer", "old", 15, true, []string{"old"},
					[]string{"A Classic Load Balancer has no TLS 1.3 and no post-quantum policy."},
					[]string{"Move this listener to an application or network load balancer with ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09."})
				out = append(out, model.CloudResource{Kind: "elb-listener", ID: name,
					Attrs: map[string]string{"protocol": proto, "scheme": aws.ToString(lb.Scheme)}, Score: sc})
			}
		}
	}
	return limit("elb", out, &notes), notes
}

type certRef struct{ arn, domain string }

func acmCerts(ctx context.Context, c *awsClients) ([]model.CloudResource, []string) {
	var certs []certRef
	p := acm.NewListCertificatesPaginator(c.acm, &acm.ListCertificatesInput{CertificateStatuses: []acmtypes.CertificateStatus{acmtypes.CertificateStatusIssued}})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, []string{errNote("acm", err)}
		}
		for _, s := range page.CertificateSummaryList {
			certs = append(certs, certRef{aws.ToString(s.CertificateArn), aws.ToString(s.DomainName)})
		}
	}
	var notes []string
	certs = limit("acm", certs, &notes)
	out := parallel(ctx, certs, func(r certRef) (model.CloudResource, bool) {
		d, err := c.acm.DescribeCertificate(ctx, &acm.DescribeCertificateInput{CertificateArn: aws.String(r.arn)})
		if err != nil || d.Certificate == nil {
			return model.CloudResource{}, false
		}
		cert := d.Certificate
		algo := string(cert.KeyAlgorithm)
		var sc model.Score
		if algo == "" {
			sc = score.Finish(r.domain, "aws", r.arn, "elliptic", 40, false, []string{"elliptic"}, []string{"ACM did not report a key algorithm."}, nil)
		} else {
			sc = score.PolicyScore(r.domain, "aws", r.arn, "", algo, "")
		}
		if cert.Type == acmtypes.CertificateTypeAmazonIssued {
			sc.Reasons = append(sc.Reasons, "ACM public certificates are not ML-DSA. Type is AMAZON_ISSUED.")
		}
		if a := acmCertAction(cert.Type, sc); a != "" {
			sc.Actions = []string{a}
		}
		notAfter := ""
		if cert.NotAfter != nil {
			notAfter = cert.NotAfter.UTC().Format(time.RFC3339)
		}
		return model.CloudResource{Kind: "acm-certificate", ID: r.domain,
			Attrs: map[string]string{"key_algorithm": algo, "type": string(cert.Type), "not_after": notAfter, "in_use": fmt.Sprint(len(cert.InUseBy))},
			Score: sc}, true
	})
	notes = append(notes, missed("acm", len(certs)-len(out))...)
	return out, notes
}

// acmCertAction replaces the generic key advice, which is written for
// CA keys, with what the owner of an ACM certificate can actually do.
// A post-quantum certificate keeps the advice it has.
func acmCertAction(typ acmtypes.CertificateType, sc model.Score) string {
	if sc.Family == "pq-pure" {
		return ""
	}
	if sc.Alarm {
		if sc.Family == "elliptic" {
			switch typ {
			case acmtypes.CertificateTypePrivate:
				return "Reissue this certificate on P-384 or RSA of at least 3072 bits. A private certificate can come from an ML-DSA CA. P-256 is an error."
			case acmtypes.CertificateTypeImported:
				return "Reissue this certificate on P-384 or RSA of at least 3072 bits and import it again. ACM imports only RSA and ECDSA. P-256 is an error."
			default:
				return "Reissue this certificate on P-384 or RSA of at least 3072 bits. ACM public certificates cannot be ML-DSA. P-256 is an error."
			}
		}
		return "Replace this certificate. Its key is too short to trust."
	}
	switch typ {
	case acmtypes.CertificateTypeAmazonIssued:
		return "Nothing to change now. ACM cannot issue an ML-DSA public certificate and renews this one itself. Check again when public CAs issue post-quantum certificates."
	case acmtypes.CertificateTypePrivate:
		return "Issue it from an ML-DSA private CA in AWS Private CA to make it post-quantum."
	case acmtypes.CertificateTypeImported:
		return "ACM imports only RSA and ECDSA certificates. To get ML-DSA, issue it from an ML-DSA private CA instead."
	}
	return ""
}

func privateCAs(ctx context.Context, c *awsClients) ([]model.CloudResource, []string) {
	var notes []string
	var out []model.CloudResource
	p := acmpca.NewListCertificateAuthoritiesPaginator(c.pca, &acmpca.ListCertificateAuthoritiesInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return out, []string{errNote("acm-pca", err)}
		}
		for _, ca := range page.CertificateAuthorities {
			if ca.Status == pcatypes.CertificateAuthorityStatusDeleted {
				continue
			}
			arn := aws.ToString(ca.Arn)
			var algo, sign, name string
			if cfg := ca.CertificateAuthorityConfiguration; cfg != nil {
				algo, sign = string(cfg.KeyAlgorithm), string(cfg.SigningAlgorithm)
				if cfg.Subject != nil {
					name = aws.ToString(cfg.Subject.CommonName)
				}
			}
			if name == "" {
				name = lastPart(arn)
			}
			var sc model.Score
			if algo == "" {
				sc = score.Finish(name, "aws", arn, "elliptic", 40, false, []string{"elliptic"},
					[]string{"Private CA did not report a key algorithm."}, nil)
			} else {
				sc = score.PolicyScore(name, "aws", arn, "", algo, "")
			}
			if !strings.Contains(strings.ToUpper(algo), "ML_DSA") {
				sc.Actions = append(sc.Actions, "A CA key cannot change. Create a new private CA with key algorithm ML_DSA_65 or ML_DSA_87 beside this one and move issuance over.")
			}
			out = append(out, model.CloudResource{Kind: "acm-pca", ID: name,
				Attrs: map[string]string{"key_algorithm": algo, "signing_algorithm": sign, "status": string(ca.Status), "type": string(ca.Type)},
				Score: sc})
		}
	}
	return limit("acm-pca", out, &notes), notes
}

type keyRef struct{ id, arn string }

func kmsKeys(ctx context.Context, c *awsClients) ([]model.CloudResource, []string) {
	var all []keyRef
	p := kms.NewListKeysPaginator(c.kms, &kms.ListKeysInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, []string{errNote("kms", err)}
		}
		for _, k := range page.Keys {
			all = append(all, keyRef{aws.ToString(k.KeyId), aws.ToString(k.KeyArn)})
		}
	}
	alias := map[string]string{}
	awsManaged := map[string]bool{}
	ap := kms.NewListAliasesPaginator(c.kms, &kms.ListAliasesInput{})
	for ap.HasMorePages() {
		page, err := ap.NextPage(ctx)
		if err != nil {
			break // aliases only make names nicer
		}
		for _, x := range page.Aliases {
			target, name := aws.ToString(x.TargetKeyId), aws.ToString(x.AliasName)
			if target == "" {
				continue
			}
			if strings.HasPrefix(name, "alias/aws/") {
				awsManaged[target] = true
				continue
			}
			if alias[target] == "" {
				alias[target] = name
			}
		}
	}
	var keys []keyRef
	for _, k := range all {
		if !awsManaged[k.id] {
			keys = append(keys, k)
		}
	}
	var notes []string
	keys = limit("kms", keys, &notes)
	var mu sync.Mutex
	skipped := 0
	out := parallel(ctx, keys, func(k keyRef) (model.CloudResource, bool) {
		d, err := c.kms.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: aws.String(k.id)})
		if err != nil || d.KeyMetadata == nil {
			return model.CloudResource{}, false
		}
		m := d.KeyMetadata
		spec := strings.ToUpper(string(m.KeySpec))
		if spec == "" || strings.HasPrefix(spec, "SYMMETRIC") || strings.HasPrefix(spec, "HMAC") || m.KeyState == kmstypes.KeyStatePendingDeletion {
			mu.Lock()
			skipped++
			mu.Unlock()
			return model.CloudResource{}, false
		}
		name := alias[k.id]
		if name == "" {
			name = k.id
		}
		sc := score.PolicyScore(name, "aws", k.arn, "", spec, "")
		if !strings.HasPrefix(spec, "ML_DSA") && !strings.HasPrefix(spec, "ML_KEM") {
			sc.Actions = append(sc.Actions, "A KMS key spec cannot change. Create a new key with key spec ML_DSA_65 for signing and move callers to it.")
		}
		return model.CloudResource{Kind: "kms-key", ID: name,
			Attrs: map[string]string{"key_spec": spec, "key_usage": string(m.KeyUsage), "key_manager": string(m.KeyManager), "state": string(m.KeyState)},
			Score: sc}, true
	})
	notes = append(notes, missed("kms", len(keys)-len(out)-skipped)...)
	if skipped > 0 {
		notes = append(notes, fmt.Sprintf("kms: %d symmetric, HMAC, or pending-deletion keys are not graded. A quantum computer does not break AES-256.", skipped))
	}
	return out, notes
}

func s3Buckets(ctx context.Context, c *awsClients) ([]model.CloudResource, []string) {
	var names []string
	p := s3.NewListBucketsPaginator(c.s3, &s3.ListBucketsInput{BucketRegion: aws.String(c.region)})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, []string{errNote("s3", err)}
		}
		for _, b := range page.Buckets {
			names = append(names, aws.ToString(b.Name))
		}
	}
	var notes []string
	names = limit("s3", names, &notes)
	var mu sync.Mutex
	denied := 0
	out := parallel(ctx, names, func(name string) (model.CloudResource, bool) {
		pol := ""
		r, err := c.s3.GetBucketPolicy(ctx, &s3.GetBucketPolicyInput{Bucket: aws.String(name)})
		if err != nil {
			if errCode(err) != "NoSuchBucketPolicy" {
				mu.Lock()
				denied++
				mu.Unlock()
				return model.CloudResource{Kind: "s3-bucket", ID: name,
					Attrs: map[string]string{"tls_enforced": "unknown"},
					Score: score.Finish(name, "aws", "s3://"+name, "elliptic", 40, false, []string{"elliptic"},
						[]string{"The bucket policy could not be read, so plain HTTP access is unknown.", s3Endpoint}, nil)}, true
			}
		} else {
			pol = aws.ToString(r.Policy)
		}
		tlsOnly, minTLS := s3PolicyTLS(pol)
		return model.CloudResource{Kind: "s3-bucket", ID: name,
			Attrs: map[string]string{"tls_enforced": fmt.Sprint(tlsOnly), "min_tls": minTLS},
			Score: s3Score(name, tlsOnly, minTLS)}, true
	})
	if denied > 0 {
		notes = append(notes, fmt.Sprintf("s3: %d bucket policies could not be read.", denied))
	}
	return out, notes
}

func cloudFront(ctx context.Context, c *awsClients) ([]model.CloudResource, []string) {
	var notes []string
	var out []model.CloudResource
	p := cloudfront.NewListDistributionsPaginator(c.cloudfront, &cloudfront.ListDistributionsInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return out, []string{errNote("cloudfront", err)}
		}
		if page.DistributionList == nil {
			continue
		}
		for _, d := range page.DistributionList.Items {
			id := aws.ToString(d.Id)
			name := aws.ToString(d.DomainName)
			if d.Aliases != nil && len(d.Aliases.Items) > 0 {
				name = d.Aliases.Items[0]
			}
			minProto, defCert := "", false
			if vc := d.ViewerCertificate; vc != nil {
				minProto, defCert = string(vc.MinimumProtocolVersion), aws.ToBool(vc.CloudFrontDefaultCertificate)
			}
			sc := CloudFrontScore(name, id, minProto, defCert)
			plain, old := 0, 0
			if d.Origins != nil {
				for _, o := range d.Origins.Items {
					co := o.CustomOriginConfig
					if co == nil {
						continue
					}
					if co.OriginProtocolPolicy == cftypes.OriginProtocolPolicyHttpOnly {
						plain++
					}
					if co.OriginSslProtocols != nil {
						for _, sp := range co.OriginSslProtocols.Items {
							if sp == cftypes.SslProtocolSSLv3 || sp == cftypes.SslProtocolTLSv1 || sp == cftypes.SslProtocolTLSv11 {
								old++
								break
							}
						}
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
				Attrs: map[string]string{"id": id, "min_protocol": minProto, "default_cert": fmt.Sprint(defCert), "enabled": fmt.Sprint(aws.ToBool(d.Enabled))},
				Score: sc})
		}
	}
	return limit("cloudfront", out, &notes), notes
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
