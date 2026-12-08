// Package ready is the provider capability list.
// It separates what is already possible from what a customer cannot turn on yet.
// Statements are dated. A later provider change can move a row.
package ready

// Checked is the day the AWS and Azure statements below were read.
const Checked = "2026-12-05"

// Item is one provider capability.
type Item struct {
	Provider string `json:"provider"`
	Service  string `json:"service"`
	Area     string `json:"area"`
	Status   string `json:"status"` // done, opt-in, coming-soon, unavailable
	Detail   string `json:"detail"`
	Source   string `json:"source,omitempty"`
}

// AWSCertDone is where an ML-DSA certificate or signature can already be created.
func AWSCertDone() []Item {
	return []Item{
		{Provider: "aws", Service: "AWS Private CA", Area: "certificate", Status: "done",
			Detail: "Create an ML-DSA certificate authority and issue certificates, CRLs, and OCSP responses. Parameter sets are ML-DSA-44, ML-DSA-65, and ML-DSA-87. Available in commercial regions, GovCloud, and China. This is opt-in: you create a new CA hierarchy.",
			Source: "https://aws.amazon.com/about-aws/whats-new/2025/11/aws-private-ca-post-quantum-digital-certificates/"},
		{Provider: "aws", Service: "AWS KMS", Area: "signature", Status: "done",
			Detail: "Create ML-DSA signing keys (ML_DSA_44, ML_DSA_65, ML_DSA_87) and call Sign and Verify. ML-KEM keys for Encapsulate and Decapsulate are also available, except in Middle East (UAE), Middle East (Bahrain), and China.",
			Source: "https://aws.amazon.com/blogs/security/how-to-create-post-quantum-signatures-using-aws-kms-and-ml-dsa/"},
		{Provider: "aws", Service: "IAM Roles Anywhere", Area: "certificate", Status: "done",
			Detail: "Trust anchors and end-entity certificates can be ML-DSA. Workloads outside AWS can authenticate with those certificates.",
			Source: "https://aws.amazon.com/about-aws/whats-new/2026/03/iam-roles-anywhere-post-quantum-digital-certificates/"},
		{Provider: "aws", Service: "AWS CloudHSM", Area: "certificate", Status: "done",
			Detail: "CloudHSM holds ML-DSA keys. OpenSSL Provider in client SDK 5.18 and later can build CSRs and certificates with those keys. The TLS stack on the host still has to offer the ML-DSA signature algorithms.",
			Source: "https://docs.aws.amazon.com/cloudhsm/latest/userguide/ki-openssl-provider-sdk.html"},
	}
}

// AWSCertUnavailable is where a post-quantum certificate still cannot be issued or presented.
func AWSCertUnavailable() []Item {
	return []Item{
		{Provider: "aws", Service: "AWS Certificate Manager public certificates", Area: "certificate", Status: "unavailable",
			Detail: "Public ACM certificates are RSA or ECDSA. ACM does not issue ML-DSA. The November 2026 Essentials and Pro plans add an inventory across accounts. They do not add a post-quantum key algorithm. Importing a certificate is also limited to RSA and ECDSA.",
			Source: "https://aws.amazon.com/blogs/security/quantum-resistant-signing-on-aws-part-2-enforce-your-ml-dsa-algorithm-policy-with-scps-and-iam/"},
		{Provider: "aws", Service: "Application Load Balancer and Network Load Balancer", Area: "certificate", Status: "unavailable",
			Detail: "A listener can negotiate hybrid ML-KEM when you select a PQ security policy. The certificate on that listener is still RSA or ECDSA. An ML-DSA certificate cannot be bound. Key exchange and the certificate are different upgrades.",
			Source: "https://aws.amazon.com/blogs/security/quantum-resistant-signing-on-aws-part-2-enforce-your-ml-dsa-algorithm-policy-with-scps-and-iam/"},
		{Provider: "aws", Service: "Amazon API Gateway", Area: "certificate", Status: "unavailable",
			Detail: "A REST API custom domain can opt into a PQ TLS policy for key exchange. The certificate is an ACM certificate, so it is not ML-DSA. The connection from API Gateway to the backend is TLS 1.2 and has no post-quantum key exchange.",
			Source: "https://aws.amazon.com/security/post-quantum-cryptography/aws-pq-readiness-confidentiality/"},
		{Provider: "aws", Service: "Amazon CloudFront", Area: "certificate", Status: "unavailable",
			Detail: "Viewer key exchange already prefers hybrid ML-KEM on every security policy, with nothing to configure. The viewer certificate is a public ACM certificate, so it is not ML-DSA. The connection from CloudFront to the origin does not have post-quantum key exchange yet.",
			Source: "https://aws.amazon.com/security/post-quantum-cryptography/aws-pq-readiness-confidentiality/"},
		{Provider: "aws", Service: "Classic Load Balancer", Area: "key-exchange", Status: "unavailable",
			Detail: "No post-quantum plan. Classic Load Balancer does not offer TLS 1.3. Move the workload to an Application or Network Load Balancer and set a PQ security policy.",
			Source: "https://aws.amazon.com/security/post-quantum-cryptography/aws-pq-readiness-confidentiality/"},
		{Provider: "aws", Service: "Public web PKI", Area: "certificate", Status: "unavailable",
			Detail: "No public CA issues an ML-DSA certificate that browsers trust. Chrome's public-web plan for post-quantum server authentication is Merkle Tree Certificates, not an ML-DSA certificate in today's root program. Private PKI can use ML-DSA now.",
			Source: "https://blog.google/security/keeping-https-connections-safe-in-chrome/"},
	}
}

// AWSKex is key exchange that is separate from the certificate.
func AWSKex() []Item {
	return []Item{
		{Provider: "aws", Service: "CloudFront viewer", Area: "key-exchange", Status: "done",
			Detail: "Hybrid ML-KEM is already preferred on existing viewer security policies. Do not flag a distribution for a missing PQ policy. A P-256 certificate is a failure. The origin hop is still not post-quantum.",
			Source: "https://aws.amazon.com/security/post-quantum-cryptography/aws-pq-readiness-confidentiality/"},
		{Provider: "aws", Service: "CloudFront origin", Area: "key-exchange", Status: "coming-soon",
			Detail: "AWS lists post-quantum key exchange from CloudFront to the origin as coming soon.",
			Source: "https://aws.amazon.com/security/post-quantum-cryptography/aws-pq-readiness-confidentiality/"},
		{Provider: "aws", Service: "Application and Network Load Balancer listeners", Area: "key-exchange", Status: "opt-in",
			Detail: "Set ssl_policy to ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09, or the FIPS variant ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09. CNSA 2.0 policies such as ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP2-FIPS-PQ-2026-07 use pure ML-KEM-1024, not a hybrid. A listener created in the console defaults to the 2025-09 PQ policy. A listener created by the AWS CLI, CloudFormation, CDK, or Terraform with no policy defaults to ELBSecurityPolicy-2016-08.",
			Source: "https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html"},
		{Provider: "aws", Service: "API Gateway REST", Area: "key-exchange", Status: "opt-in",
			Detail: "Select a security policy whose name contains PQ, such as SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09.",
			Source: "https://aws.amazon.com/security/post-quantum-cryptography/aws-pq-readiness-confidentiality/"},
		{Provider: "aws", Service: "Aurora MySQL, Aurora PostgreSQL, RDS for PostgreSQL, DocumentDB", Area: "key-exchange", Status: "opt-in",
			Detail: "Aurora MySQL 8.4.8 and later, Aurora PostgreSQL 18 and RDS for PostgreSQL 18 (ssl_groups), and DocumentDB 8.0.3 can negotiate hybrid ML-KEM. Older engine versions cannot. The certificate on the database is still classical.",
			Source: "https://aws.amazon.com/about-aws/whats-new/2026/10/aurora-postgresql-post-quantum-tls-key-exchange/"},
		{Provider: "aws", Service: "Site-to-Site VPN", Area: "key-exchange", Status: "opt-in",
			Detail: "Since 19 November 2026 a tunnel can use an ML-KEM key exchange after you set it on the tunnel options. This is not a certificate.",
			Source: "https://aws.amazon.com/about-aws/whats-new/2026/11/site-to-site-vpn-post-quantum/"},
		{Provider: "aws", Service: "Service endpoints (S3, KMS, ACM, Secrets Manager, IAM, and others)", Area: "key-exchange", Status: "done",
			Detail: "The AWS side negotiates hybrid ML-KEM when the client offers it. DynamoDB Accelerator and DynamoDB FIPS endpoints are still listed as coming soon. S3 Multi-Region Access Points are not covered yet. Customers update the SDK, CLI, or operating-system TLS library.",
			Source: "https://aws.amazon.com/security/post-quantum-cryptography/aws-pq-readiness-confidentiality/"},
	}
}

// Azure is the short Azure list. Key Vault still has no post-quantum certificate.
func Azure() []Item {
	return []Item{
		{Provider: "azure", Service: "Front Door", Area: "key-exchange", Status: "done",
			Detail: "The Standard key-exchange policy includes X25519MLKEM768 and SecP256r1MLKEM768 and is the default. It does not cover the connection from Front Door to the origin, and it is not an ML-DSA certificate.",
			Source: "https://cmsinfosec.com/guides/post-quantum-aws-azure-google-cloud/"},
		{Provider: "azure", Service: "App Service and Functions", Area: "key-exchange", Status: "opt-in",
			Detail: "Microsoft began rolling out X25519MLKEM768 for TLS 1.3 clients on 9 November 2026. There is no switch to require it, and the hop from the front end to the worker is outside that rollout.",
			Source: "https://cmsinfosec.com/guides/post-quantum-aws-azure-google-cloud/"},
		{Provider: "azure", Service: "Key Vault certificates and keys", Area: "certificate", Status: "unavailable",
			Detail: "Key Vault and Managed HSM have no ML-DSA or ML-KEM key type. Certificates stay RSA or elliptic curve. A post-quantum certificate cannot be created here yet.",
			Source: "https://cmsinfosec.com/guides/post-quantum-aws-azure-google-cloud/"},
		{Provider: "azure", Service: "Application Gateway", Area: "key-exchange", Status: "opt-in",
			Detail: "Old predefined policies (AppGwSslPolicy20150501 and AppGwSslPolicy20170401) still allow TLS before 1.2. AppGwSslPolicy20220101 is classical TLS 1.2 and 1.3. There is no ML-DSA listener certificate.",
			Source: "https://learn.microsoft.com/en-us/azure/application-gateway/application-gateway-ssl-policy-overview"},
	}
}

// Gap is the platform limit for a Terraform resource type.
// An empty string means this type has no extra certificate gap to call out.
func Gap(resourceType string) string {
	switch resourceType {
	case "aws_lb_listener", "aws_alb_listener":
		return "Platform gap: this listener can use a hybrid ML-KEM policy, and it cannot present an ML-DSA certificate."
	case "aws_elb":
		return "Platform gap: Classic Load Balancer has no post-quantum plan."
	case "aws_acm_certificate":
		return "Platform gap: ACM public certificates cannot be ML-DSA. Use a Private CA for a private ML-DSA certificate."
	case "aws_iam_server_certificate":
		return "Platform gap: an IAM server certificate cannot be ML-DSA."
	case "aws_api_gateway_domain_name", "aws_apigatewayv2_domain_name":
		return "Platform gap: the custom-domain certificate is an ACM certificate, so it cannot be ML-DSA. REST key exchange is a separate opt-in policy. The backend hop has no post-quantum key exchange."
	case "aws_cloudfront_distribution":
		return "Platform gap: the viewer certificate cannot be ML-DSA, and the origin hop has no post-quantum key exchange yet. Viewer key exchange is already hybrid."
	case "azurerm_key_vault_key", "azurerm_key_vault_certificate":
		return "Platform gap: Key Vault cannot create an ML-DSA key or certificate yet."
	case "azurerm_cdn_frontdoor_custom_domain":
		return "Platform gap: Front Door hybrid key exchange does not make the custom-domain certificate post-quantum, and it does not cover the origin hop."
	case "azurerm_application_gateway":
		return "Platform gap: Application Gateway has no ML-DSA listener certificate. The TLS policy is a separate setting."
	default:
		return ""
	}
}

// awsKinds names the inventory kinds each AWS item is about. An item
// with no entry has nothing in the inventory that shows it is in use.
var awsKinds = map[string][]string{
	"AWS Private CA": {"acm-pca"},
	"AWS KMS":        {"kms-key"},
	"AWS Certificate Manager public certificates":         {"acm-certificate"},
	"Application Load Balancer and Network Load Balancer": {"elbv2-listener"},
	"Amazon API Gateway":                                  {"apigateway-domain", "apigateway-rest-api", "apigatewayv2-domain"},
	"Amazon CloudFront":                                   {"cloudfront"},
	"Classic Load Balancer":                               {"elb-listener"},
	"Public web PKI":                                      {"acm-certificate", "cloudfront", "elbv2-listener", "apigateway-domain", "apigatewayv2-domain"},
	"CloudFront viewer":                                   {"cloudfront"},
	"CloudFront origin":                                   {"cloudfront"},
	"Application and Network Load Balancer listeners":     {"elbv2-listener"},
	"API Gateway REST":                                    {"apigateway-domain", "apigateway-rest-api"},
	"Aurora MySQL, Aurora PostgreSQL, RDS for PostgreSQL, DocumentDB": {"rds-cluster", "rds-instance"},
	"Site-to-Site VPN": {"vpn-connection"},
	"Service endpoints (S3, KMS, ACM, Secrets Manager, IAM, and others)": {"s3-bucket", "kms-key", "acm-certificate", "acm-pca"},
}

// InUse keeps the AWS items whose service has at least one resource of
// a kind in have. The rest are left out, so a report lists only what
// the account runs.
func InUse(items []Item, have map[string]bool) []Item {
	var out []Item
	for _, it := range items {
		for _, k := range awsKinds[it.Service] {
			if have[k] {
				out = append(out, it)
				break
			}
		}
	}
	return out
}
