package ready

import "testing"

func TestInUse(t *testing.T) {
	all := append(append(AWSCertDone(), AWSCertUnavailable()...), AWSKex()...)
	got := InUse(all, map[string]bool{"s3-bucket": true, "cloudfront": true, "acm-certificate": true})
	names := map[string]bool{}
	for _, it := range got {
		names[it.Service] = true
	}
	for _, want := range []string{"AWS Certificate Manager public certificates", "Amazon CloudFront", "Public web PKI",
		"CloudFront viewer", "CloudFront origin", "Service endpoints (S3, KMS, ACM, Secrets Manager, IAM, and others)"} {
		if !names[want] {
			t.Errorf("missing %q", want)
		}
	}
	for _, not := range []string{"AWS Private CA", "AWS KMS", "IAM Roles Anywhere", "AWS CloudHSM",
		"Classic Load Balancer", "Amazon API Gateway", "Site-to-Site VPN"} {
		if names[not] {
			t.Errorf("%q listed without a resource", not)
		}
	}
	if len(InUse(all, nil)) != 0 {
		t.Error("nothing in use should keep no rows")
	}
}

// Every AWS row with an inventory kind must name the exact Service
// string, or a rename would hide the row for good.
func TestAWSKindsMatchItems(t *testing.T) {
	services := map[string]bool{}
	for _, it := range append(append(AWSCertDone(), AWSCertUnavailable()...), AWSKex()...) {
		services[it.Service] = true
	}
	for s := range awsKinds {
		if !services[s] {
			t.Errorf("awsKinds names %q, which is not an AWS row", s)
		}
	}
}
