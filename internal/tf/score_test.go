package tf

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseSkipsStringsAndHTTP(t *testing.T) {
	src := `
resource "aws_lb_listener" "web" {
  protocol = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-2016-08"
}
resource "aws_lb_listener" "pq" {
  protocol = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
}
resource "aws_lb_listener" "plain" {
  protocol = "HTTP"
  port = 80
}
resource "aws_s3_bucket" "note" {
  bucket = "resource is not a block"
}
resource "azurerm_storage_account" "sa" {
  min_tls_version = "TLS1_0"
}
resource "aws_kms_key" "sign" {
  key_spec = "ML_DSA_65"
}
resource "aws_kms_key" "aes" {
  key_spec = "SYMMETRIC_DEFAULT"
}
resource "aws_acmpca_certificate_authority" "ca" {
  key_algorithm = "ML_DSA_87"
}
`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	hits, err := ScanDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, h := range hits {
		got[h.Address] = h.Score.Family + ":" + boolWord(h.Score.Alarm)
	}
	if _, ok := got["aws_lb_listener.plain"]; ok {
		t.Fatalf("HTTP listener should be omitted: %+v", got)
	}
	if _, ok := got["aws_kms_key.aes"]; ok {
		t.Fatalf("symmetric KMS key should be omitted: %+v", got)
	}
	if _, ok := got["aws_s3_bucket.note"]; ok {
		t.Fatalf("bucket description should not become a resource: %+v", got)
	}
	want := map[string]string{
		"aws_lb_listener.web":                 "old:true",
		"aws_lb_listener.pq":                  "pq-hybrid:false",
		"azurerm_storage_account.sa":          "old:true",
		"aws_kms_key.sign":                    "pq-pure:false",
		"aws_acmpca_certificate_authority.ca": "pq-pure:false",
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("%s = %q, want %q in %+v", k, got[k], v, got)
		}
	}
}

func boolWord(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
