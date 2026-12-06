package tf

import "testing"

func FuzzParse(f *testing.F) {
	f.Add(`resource "aws_lb_listener" "x" { ssl_policy = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09" }`)
	f.Add(`resource "a" "b" { x = "${var.y}" /* c */ # d
}`)
	f.Add(`resource "a" "b" { inner { k = <<EOT
heredoc
EOT
} }`)
	f.Add(`resource "`)
	f.Fuzz(func(t *testing.T, src string) {
		_ = Parse(src)
	})
}
