package tf

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/jverhoeks/postquantum/internal/model"
	"github.com/jverhoeks/postquantum/internal/score"
)

// ScanDir walks dir for Terraform and scores every AWS or Azure encryption setting.
func ScanDir(root string) ([]model.TFHit, error) {
	var hits []model.TFHit
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".terraform" || base == ".git" || base == "vendor" || base == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".tf") {
			return nil
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		rel := path
		if r, err := filepath.Rel(root, path); err == nil {
			rel = r
		}
		for _, res := range Parse(string(body)) {
			if res.Kind != "resource" {
				continue
			}
			if h, ok := scoreResource(rel, res); ok {
				hits = append(hits, h)
			}
		}
		return nil
	})
	return hits, err
}

func scoreResource(file string, res Resource) (model.TFHit, bool) {
	attrs := map[string]string{}
	literal := map[string]bool{}
	for _, a := range res.Attrs {
		if _, exists := attrs[a.Key]; exists && !a.Literal {
			continue
		}
		attrs[a.Key] = a.Value
		literal[a.Key] = a.Literal
	}
	if !interesting(res.Type, attrs) {
		return model.TFHit{}, false
	}
	where := file
	if res.Line > 0 {
		where = file + ":" + itoa(res.Line)
	}
	address := res.Type + "." + res.Name
	sc := grade(res.Type, address, where, attrs, literal)
	if sc.Family == "" && sc.Points == 0 && len(sc.Reasons) == 0 {
		return model.TFHit{}, false
	}
	return model.TFHit{
		File: file, Line: res.Line, Address: address, Type: res.Type, Name: res.Name,
		Attrs: attrs, Snippet: strings.TrimSpace(res.Snippet), Score: sc,
	}, true
}

func interesting(typ string, attrs map[string]string) bool {
	switch typ {
	case "aws_lb_listener", "aws_alb_listener", "aws_elb",
		"aws_cloudfront_distribution", "aws_api_gateway_domain_name", "aws_apigatewayv2_domain_name",
		"aws_opensearch_domain", "aws_elasticsearch_domain", "aws_acm_certificate",
		"aws_lb_ssl_negotiation_policy", "aws_acmpca_certificate_authority",
		"aws_kms_key", "aws_iam_server_certificate",
		"azurerm_application_gateway", "azurerm_linux_web_app", "azurerm_windows_web_app",
		"azurerm_app_service", "azurerm_linux_function_app", "azurerm_windows_function_app",
		"azurerm_function_app", "azurerm_api_management", "azurerm_mssql_server",
		"azurerm_redis_cache", "azurerm_storage_account", "azurerm_key_vault_key",
		"azurerm_key_vault_certificate", "azurerm_cdn_frontdoor_custom_domain",
		"azurerm_postgresql_flexible_server", "azurerm_mysql_flexible_server":
		return true
	}
	for _, k := range []string{"ssl_policy", "minimum_protocol_version", "min_protocol_version", "minimum_tls_version", "min_tls_version", "security_policy", "tls_security_policy", "key_algorithm", "key_type", "key_spec", "customer_master_key_spec", "curve"} {
		if _, ok := attrs[k]; ok {
			return true
		}
	}
	return false
}

func grade(typ, address, where string, attrs map[string]string, literal map[string]bool) model.Score {
	proto := strings.ToUpper(first(attrs, "protocol", "lb_protocol"))
	if typ == "aws_lb_listener" || typ == "aws_alb_listener" {
		if proto == "HTTP" || proto == "TCP" || proto == "UDP" || proto == "TCP_UDP" {
			return score.Finish(address, "terraform", where, "", 0, false, nil, nil, nil)
		}
		policy := first(attrs, "ssl_policy")
		if policy != "" && !literal["ssl_policy"] {
			return score.Finish(address, "terraform", where, "elliptic", 40, false, []string{"elliptic"}, []string{"ssl_policy is " + policy + ", not a literal. Open that value before calling it post-quantum."}, []string{"Point ssl_policy at ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09."})
		}
		return score.PolicyScore(address, "terraform", where, policy, "", "HTTPS")
	}
	if typ == "aws_elb" {
		p := strings.ToLower(proto)
		if p == "http" || p == "tcp" {
			return score.Finish(address, "terraform", where, "", 0, false, nil, nil, nil)
		}
		return score.Finish(address, "terraform", where, "old", 15, true, []string{"old"}, []string{"Classic aws_elb has no TLS 1.3 and no post-quantum policy. Replace it with an aws_lb listener on ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09."}, []string{"Replace aws_elb with an application or network load balancer and a PQ security policy."})
	}
	if typ == "aws_cloudfront_distribution" {
		return cloudfront(address, where, attrs, literal)
	}
	if typ == "aws_kms_key" {
		v := first(attrs, "key_spec", "customer_master_key_spec")
		n := strings.ToLower(v)
		if v == "" || strings.Contains(n, "symmetric") || strings.Contains(n, "hmac") {
			return score.Finish(address, "terraform", where, "", 0, false, nil, nil, nil)
		}
		k := keyOf(attrs, "key_spec", "customer_master_key_spec")
		if !literal[k] {
			return score.Finish(address, "terraform", where, "elliptic", 40, false, []string{"elliptic"}, []string{k + " is " + v + ", not a literal."}, nil)
		}
		return score.PolicyScore(address, "terraform", where, "", v, "")
	}
	if typ == "aws_acmpca_certificate_authority" {
		v := first(attrs, "key_algorithm")
		if v == "" {
			return score.Finish(address, "terraform", where, "elliptic", 40, false, []string{"elliptic"}, []string{"Private CA has no key_algorithm. ML-DSA is available: ML_DSA_44, ML_DSA_65, or ML_DSA_87."}, []string{"Set key_algorithm = \"ML_DSA_65\" or \"ML_DSA_87\" on the private CA."})
		}
		if !literal["key_algorithm"] {
			return score.Finish(address, "terraform", where, "elliptic", 40, false, []string{"elliptic"}, []string{"key_algorithm is " + v + ", not a literal."}, nil)
		}
		return score.PolicyScore(address, "terraform", where, "", v, "")
	}
	if typ == "aws_iam_server_certificate" {
		return score.Finish(address, "terraform", where, "elliptic", 40, false, []string{"elliptic"}, []string{"An IAM server certificate is uploaded material. AWS does not take an ML-DSA certificate on this resource. Prefer AWS Private CA for a private ML-DSA certificate, and ACM only where a public RSA or ECDSA certificate is required."}, nil)
	}
	if v := first(attrs, "minimum_protocol_version", "min_protocol_version"); v != "" {
		if literal[keyOf(attrs, "minimum_protocol_version", "min_protocol_version")] {
			return score.MinTLSScore(address, "terraform", where, v)
		}
	}
	if v := first(attrs, "minimum_tls_version", "min_tls_version"); v != "" {
		k := keyOf(attrs, "minimum_tls_version", "min_tls_version")
		if literal[k] {
			return score.MinTLSScore(address, "terraform", where, v)
		}
		return score.Finish(address, "terraform", where, "elliptic", 40, false, []string{"elliptic"}, []string{k + " is " + v + ", not a literal."}, nil)
	}
	if v := first(attrs, "ssl_policy", "security_policy", "tls_security_policy"); v != "" {
		k := keyOf(attrs, "ssl_policy", "security_policy", "tls_security_policy")
		if !literal[k] {
			return score.Finish(address, "terraform", where, "elliptic", 40, false, []string{"elliptic"}, []string{k + " is " + v + ", not a literal."}, nil)
		}
		return score.PolicyScore(address, "terraform", where, v, "", "HTTPS")
	}
	if v := first(attrs, "key_algorithm", "key_type", "key_spec", "customer_master_key_spec", "curve"); v != "" {
		k := keyOf(attrs, "key_algorithm", "key_type", "key_spec", "customer_master_key_spec", "curve")
		if !literal[k] {
			return score.Finish(address, "terraform", where, "elliptic", 40, false, []string{"elliptic"}, []string{k + " is " + v + ", not a literal."}, nil)
		}
		return score.PolicyScore(address, "terraform", where, "", v, "")
	}
	// Known encryption resources with nothing declared.
	switch typ {
	case "azurerm_storage_account", "azurerm_linux_web_app", "azurerm_windows_web_app", "azurerm_app_service",
		"azurerm_function_app", "azurerm_linux_function_app", "azurerm_windows_function_app",
		"azurerm_redis_cache", "azurerm_mssql_server":
		return score.Finish(address, "terraform", where, "elliptic", 40, false, []string{"elliptic"}, []string{"No minimum_tls_version is set on " + typ + ". The platform default may still accept TLS 1.0."}, []string{"Set minimum_tls_version = \"1.2\" and prefer 1.3 where the resource allows it."})
	case "aws_acm_certificate":
		return score.Finish(address, "terraform", where, "elliptic", 40, false, []string{"elliptic"}, []string{"aws_acm_certificate does not set key_algorithm. Public ACM certificates are RSA or ECDSA. ACM does not issue ML-DSA."}, []string{"Set key_algorithm to EC_secp384r1 or RSA_3072. Avoid EC_prime256v1. For an ML-DSA certificate, use aws_acmpca_certificate_authority, not ACM."})
	default:
		return score.Finish(address, "terraform", where, "elliptic", 40, false, []string{"elliptic"}, []string{"Encryption resource has no policy, key, or minimum TLS version to grade."}, nil)
	}
}

func cloudfront(address, where string, attrs map[string]string, literal map[string]bool) model.Score {
	notes := []string{
		"CloudFront viewer connections already prefer hybrid ML-KEM on every security policy. There is no PQ switch to turn on for that hop.",
		"CloudFront to the origin does not have post-quantum key exchange yet. AWS lists that hop as coming soon.",
		"The viewer certificate is a public ACM certificate. ACM issues RSA and ECDSA only, so an ML-DSA certificate cannot be attached here.",
	}
	min := first(attrs, "minimum_protocol_version")
	if min != "" && literal["minimum_protocol_version"] {
		sc := score.MinTLSScore(address, "terraform", where, min)
		sc.Reasons = append(sc.Reasons, notes...)
		return sc
	}
	sc := score.Finish(address, "terraform", where, "elliptic", 70, false, []string{"elliptic"}, notes, nil)
	return sc
}

func first(attrs map[string]string, keys ...string) string {
	for _, k := range keys {
		if v, ok := attrs[k]; ok && strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func keyOf(attrs map[string]string, keys ...string) string {
	for _, k := range keys {
		if _, ok := attrs[k]; ok {
			return k
		}
	}
	return keys[0]
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [16]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
